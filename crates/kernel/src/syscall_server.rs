//! Syscall server — exposes the kernel over a socket as an agent↔kernel boundary.
//!
//! This is the network/IPC face of [`AgentKernelImpl`] ("kernel-as-server").
//! Agents — in-process, or in separate Rust processes via the SDK — drive the
//! kernel by sending **syscalls** (newline-delimited JSON) over a connection;
//! each is dispatched to the same kernel methods the in-process CLI uses, so
//! every syscall still flows through the syscall gate's enforcement.
//!
//! Transport is deliberately dependency-light (tokio + serde_json, both already
//! in the workspace): one JSON [`Syscall`] per line, one JSON [`SyscallReply`]
//! per line. The wire format is plain JSON, so the boundary is language-neutral,
//! but the SDK and clients we ship are Rust. This is now the only ABI: the
//! numbered in-process prototype was excluded from v1 (see ADR-0001) and its
//! unreachable module has been removed.
//!
//! The syscall surface spans agent lifecycle (create / list / send / agent
//! info), the LLM core (the [`Syscall::SendMessage`] turn + [`Syscall::ListProviders`]),
//! the memory/storage subsystem ([`Syscall::MemoryStore`] / [`Syscall::MemoryQuery`],
//! backed by the durable SQLite facts store), tools ([`Syscall::CallTool`]), and
//! enforcement ([`Syscall::GateStats`]). Both TCP and Unix-domain-socket
//! transports are supported; an optional shared-secret token gates a connection
//! (required before any other syscall when configured) for non-loopback use.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use tokio::io::AsyncBufReadExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{watch, Semaphore};
use tracing::Instrument;

use crate::agent::AgentKernel;
use crate::auth::{Principal, Role};
use crate::cluster_consensus::{AuthorityCommand, AuthorityRejection, AuthorityResponse};
use crate::cluster_runtime::{
    authority_system_actor, sign_authority_delegation, ClusterAuthorityHandle,
};
use crate::connector::AgentConnector;
use crate::context::{ContextPressureStats, Fact, FactCategory};
use crate::observability::{AgentAction, ObservabilityEngine};
use crate::resources::ResourceBroker;
use crate::wire_io::{graceful_close_framed, read_bounded_line, write_bounded_json};
use crate::{AgentConfig, AgentKernelImpl, Priority};

/// Default simultaneous syscall connection limit.
pub use crate::wire_io::DEFAULT_MAX_CONNECTIONS as DEFAULT_WIRE_MAX_CONNECTIONS;
/// Maximum duration of the client half-close / peer-EOF handshake.
pub use crate::wire_io::GRACEFUL_CLOSE_TIMEOUT as WIRE_GRACEFUL_CLOSE_TIMEOUT;
/// Maximum time for the first frame and TLS negotiation.
pub use crate::wire_io::HANDSHAKE_TIMEOUT as WIRE_HANDSHAKE_TIMEOUT;
/// Maximum idle time between syscall frames.
pub use crate::wire_io::IDLE_TIMEOUT as WIRE_IDLE_TIMEOUT;
/// Maximum serialized syscall request or reply frame.
pub use crate::wire_io::MAX_JSON_FRAME_BYTES as MAX_WIRE_FRAME_BYTES;
/// Recommended maximum interval between application-level pings.
pub use crate::wire_io::RECOMMENDED_KEEPALIVE_INTERVAL as WIRE_KEEPALIVE_INTERVAL;
/// Maximum wall-clock duration of one dispatched syscall.
pub use crate::wire_io::REQUEST_TIMEOUT as WIRE_REQUEST_TIMEOUT;
/// Maximum queued stream events at each transport boundary.
pub use crate::wire_io::STREAM_EVENT_BUFFER_CAPACITY;

/// The wire-protocol version this build speaks.
///
/// The `Syscall`/`SyscallReply` schema is versioned independently of the crate
/// release: bump this whenever a wire-breaking change lands (a removed/renamed
/// variant or field, or a changed serialization). Additive, backward-compatible
/// changes (a new optional syscall) do **not** bump it. A client negotiates with
/// [`Syscall::Hello`] and learns the server's `[MIN_PROTOCOL_VERSION, PROTOCOL_VERSION]`
/// support window; an out-of-range client gets a clear error rather than silent
/// breakage. See `RELEASING.md` ("Toward a stable API").
pub const PROTOCOL_VERSION: u32 = 2;

/// The oldest wire-protocol version this server still accepts. Version 1 keeps
/// the released prose-only error reply; version 2 adds typed public errors.
pub const MIN_PROTOCOL_VERSION: u32 = 1;

#[cfg(test)]
#[path = "identity_admin_tests.rs"]
mod identity_admin_tests;

/// Maximum duration accepted from an untrusted wire `WaitAgent` request.
///
/// This remains below the production credential-drain bound, leaving time for
/// dispatch to release its credential lease before revocation reports an
/// incomplete drain. In-process callers can still choose their own timeout.
pub const MAX_WIRE_WAIT_AGENT_TIMEOUT_MS: u64 = 25_000;

/// Bounded-cardinality transport admission snapshot for qualification and
/// operator diagnostics. Counters aggregate every connection accepted by one
/// [`SyscallServer`] instance and never contain peer addresses or tenant data.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WireConnectionSnapshot {
    pub capacity: usize,
    pub active: usize,
    pub peak_active: usize,
    pub admitted_total: u64,
    pub rejected_total: u64,
    pub handshake_timeouts_total: u64,
    pub idle_timeouts_total: u64,
    pub io_errors_total: u64,
}

#[derive(Default)]
struct WireConnectionMetricsInner {
    capacity: std::sync::atomic::AtomicUsize,
    active: std::sync::atomic::AtomicUsize,
    peak_active: std::sync::atomic::AtomicUsize,
    admitted_total: std::sync::atomic::AtomicU64,
    rejected_total: std::sync::atomic::AtomicU64,
    handshake_timeouts_total: std::sync::atomic::AtomicU64,
    idle_timeouts_total: std::sync::atomic::AtomicU64,
    io_errors_total: std::sync::atomic::AtomicU64,
}

/// Cloneable read handle for one syscall server's connection-admission state.
#[derive(Clone)]
pub struct WireConnectionMetrics {
    inner: Arc<WireConnectionMetricsInner>,
}

impl WireConnectionMetrics {
    fn with_capacity(capacity: usize) -> Self {
        let metrics = Self {
            inner: Arc::new(WireConnectionMetricsInner::default()),
        };
        metrics
            .inner
            .capacity
            .store(capacity, std::sync::atomic::Ordering::Relaxed);
        metrics
    }

    pub fn snapshot(&self) -> WireConnectionSnapshot {
        use std::sync::atomic::Ordering;
        WireConnectionSnapshot {
            capacity: self.inner.capacity.load(Ordering::Relaxed),
            active: self.inner.active.load(Ordering::Relaxed),
            peak_active: self.inner.peak_active.load(Ordering::Relaxed),
            admitted_total: self.inner.admitted_total.load(Ordering::Relaxed),
            rejected_total: self.inner.rejected_total.load(Ordering::Relaxed),
            handshake_timeouts_total: self.inner.handshake_timeouts_total.load(Ordering::Relaxed),
            idle_timeouts_total: self.inner.idle_timeouts_total.load(Ordering::Relaxed),
            io_errors_total: self.inner.io_errors_total.load(Ordering::Relaxed),
        }
    }

    fn set_capacity(&self, capacity: usize) {
        self.inner
            .capacity
            .store(capacity, std::sync::atomic::Ordering::Relaxed);
    }

    fn reject(&self) {
        self.inner
            .rejected_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn admit(&self) -> ActiveWireConnection {
        use std::sync::atomic::Ordering;
        self.inner.admitted_total.fetch_add(1, Ordering::Relaxed);
        let active = self.inner.active.fetch_add(1, Ordering::Relaxed) + 1;
        self.inner.peak_active.fetch_max(active, Ordering::Relaxed);
        ActiveWireConnection {
            metrics: self.clone(),
        }
    }

    fn timeout(&self, first_frame: bool) {
        let counter = if first_frame {
            &self.inner.handshake_timeouts_total
        } else {
            &self.inner.idle_timeouts_total
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn io_error(&self) {
        self.inner
            .io_errors_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

struct ActiveWireConnection {
    metrics: WireConnectionMetrics,
}

impl Drop for ActiveWireConnection {
    fn drop(&mut self) {
        let previous = self
            .metrics
            .inner
            .active
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        debug_assert!(previous > 0, "wire active-connection gauge underflow");
    }
}

fn wire_wait_agent_timeout(requested_ms: u64) -> std::time::Duration {
    std::time::Duration::from_millis(requested_ms.min(MAX_WIRE_WAIT_AGENT_TIMEOUT_MS))
}

fn default_provider() -> String {
    "stub".to_string()
}
fn default_profile() -> String {
    "standard".to_string()
}
fn default_priority() -> u8 {
    3
}
fn default_tunable_audit_limit() -> usize {
    100
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn default_package_requirement() -> String {
    "*".to_string()
}

/// Explicit subject for a system-authorized irreversible erasure request.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataErasureTarget {
    Agent { agent_id: String },
    User { user_id: String },
    Tenant { tenant_id: String },
}

/// Exact destination-side ownership evidence required for a fenced mutation.
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentMutationFenceProof {
    pub cluster_id: String,
    pub owner_node_id: String,
    pub authority_term: u64,
    pub authority_generation: u64,
    pub fencing_token: u64,
    pub proof_expires_at: DateTime<Utc>,
}

/// A syscall request from an agent / SDK to the kernel.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Syscall {
    /// Trusted-system tenant administration and first-operator bootstrap.
    CreateTenant {
        name: String,
    },
    ListTenants,
    RevokeTenant {
        tenant_id: String,
        #[serde(default)]
        confirm: bool,
    },
    /// Tenant-admin operations derive scope from the authenticated principal.
    CreateUser {
        username: String,
        email: String,
        role: Role,
    },
    ListUsers,
    RevokeUser {
        user_id: String,
        #[serde(default)]
        confirm: bool,
    },
    IssueApiKey {
        user_id: String,
        name: String,
    },
    ListApiKeys,
    RevokeApiKey {
        key_id: String,
        #[serde(default)]
        confirm: bool,
    },
    /// Explicit tenant selection is available only to trusted-system callers.
    CreateUserForTenant {
        tenant_id: String,
        username: String,
        email: String,
        role: Role,
    },
    ListUsersForTenant {
        tenant_id: String,
    },
    IssueApiKeyForTenant {
        tenant_id: String,
        user_id: String,
        name: String,
    },
    ListApiKeysForTenant {
        tenant_id: String,
    },
    /// Create an agent through the full kernel path (gate registration, cgroup,
    /// namespaces, scheduler admission, procfs).
    CreateAgent {
        /// Optional authority-reserved identifier. Legacy callers omit it and
        /// the destination generates a fresh UUID.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_id: Option<String>,
        /// Exact preinstalled ownership fence required for reserved-ID
        /// creation. It prevents a delayed creator from crossing reservation
        /// expiry and cleanup.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ownership_proof: Option<AgentMutationFenceProof>,
        name: String,
        task: String,
        #[serde(default = "default_provider")]
        provider: String,
        #[serde(default = "default_profile")]
        profile: String,
        #[serde(default = "default_priority")]
        priority: u8,
    },
    /// List all agents the kernel knows about.
    ListAgents,
    /// Branch an idle agent's execution history. Child identity is caller-known
    /// for explicit reconciliation; ownership proof is required when fenced.
    CloneAgent {
        agent_id: String,
        child_agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        child_ownership_proof: Option<AgentMutationFenceProof>,
        name: String,
        #[serde(default)]
        drop_capabilities: Vec<String>,
    },
    /// Pause new work and cooperatively cancel an in-flight turn.
    PauseAgent {
        agent_id: String,
    },
    /// Make a paused agent runnable again.
    ResumeAgent {
        agent_id: String,
    },
    /// Gracefully transition an agent to its terminal state and clean up all
    /// live kernel resources.
    StopAgent {
        agent_id: String,
    },
    /// Force a terminal transition and run the same cleanup invariant as stop.
    KillAgent {
        agent_id: String,
    },
    /// Return the current durable lifecycle state.
    GetAgentStatus {
        agent_id: String,
    },
    /// Wait until an agent becomes terminal or the timeout expires. The server
    /// caps this caller-controlled value at [`MAX_WIRE_WAIT_AGENT_TIMEOUT_MS`].
    WaitAgent {
        agent_id: String,
        timeout_ms: u64,
    },
    /// List resumable in-flight turn checkpoints for one agent. Only metadata is
    /// returned; prompt/tool payloads remain protected in SQLite.
    ListGenerationCheckpoints {
        agent_id: String,
    },
    /// Resume an explicit durable checkpoint instead of the latest one.
    ResumeGenerationCheckpoint {
        agent_id: String,
        checkpoint_id: String,
    },
    /// Delete an inactive checkpoint before its retention expiry.
    DeleteGenerationCheckpoint {
        agent_id: String,
        checkpoint_id: String,
    },
    /// Drive one think→act→observe turn for an agent (LLM-backed).
    SendMessage {
        agent_id: String,
        message: String,
    },
    /// Drive one turn while emitting ordered request-scoped event frames on
    /// this connection. Cancellation is sent from another authenticated
    /// connection with [`CancelRequest`](Self::CancelRequest).
    SendMessageStream {
        request_id: String,
        agent_id: String,
        message: String,
    },
    /// Cooperatively cancel one exact active streaming request. The agent id
    /// keeps the operation inside the normal tenant ownership check.
    CancelRequest {
        request_id: String,
        agent_id: String,
    },
    /// Invoke a single tool as an agent. Goes through the syscall gate
    /// (namespace / capability / MAC / approval / cgroup membership) before the
    /// resource broker, so a denial is returned as an `Error` — enforcement
    /// applies over the wire.
    CallTool {
        agent_id: String,
        tool: String,
        #[serde(default)]
        args: serde_json::Value,
    },
    /// Discover the namespace-visible tool mount without granting tool access.
    VfsMounts {
        agent_id: String,
    },
    /// Open one canonical tool path as an ephemeral, agent-owned handle.
    VfsOpen {
        agent_id: String,
        path: String,
    },
    /// Invoke the exact opened registration through the normal tool gate.
    VfsInvoke {
        agent_id: String,
        handle: String,
        #[serde(default)]
        args: serde_json::Value,
    },
    /// Revoke a handle and reclaim its slot. Already admitted calls may finish.
    VfsClose {
        agent_id: String,
        handle: String,
    },
    VfsWorkspaceMounts {
        agent_id: String,
    },
    /// Inspect the target agent's live mount namespace.
    VfsNamespaceMounts {
        agent_id: String,
    },
    VfsMountEntries {
        agent_id: String,
        path: String,
    },
    /// Tenant Admin or trusted operator; mounts only a built-in governed backend.
    VfsMount {
        agent_id: String,
        expected_table_id: String,
        expected_generation: u64,
        path: String,
        kind: crate::vfs::mounts::MountKind,
    },
    /// Revoke the exact mount identity, rejecting stale administrative writes.
    VfsUnmount {
        agent_id: String,
        expected_table_id: String,
        expected_generation: u64,
        path: String,
        mount_id: String,
    },
    VfsOpenWorkspace {
        agent_id: String,
        request: crate::vfs::workspace::WorkspaceOpenRequest,
    },
    VfsOpenAt {
        agent_id: String,
        parent: String,
        request: crate::vfs::workspace::WorkspaceOpenRequest,
    },
    VfsDupWorkspace {
        agent_id: String,
        handle: String,
        rights: Vec<crate::vfs::workspace::WorkspaceRight>,
    },
    VfsReadWorkspace {
        agent_id: String,
        handle: String,
        #[serde(default)]
        offset: u64,
        #[serde(default = "default_workspace_read_bytes")]
        max_bytes: u32,
    },
    VfsWriteWorkspace {
        agent_id: String,
        handle: String,
        data_base64: String,
    },
    VfsListWorkspace {
        agent_id: String,
        handle: String,
    },
    VfsStatWorkspace {
        agent_id: String,
        handle: String,
    },
    VfsOpenData {
        agent_id: String,
        path: String,
        rights: Vec<crate::vfs::workspace::WorkspaceRight>,
    },
    VfsDupData {
        agent_id: String,
        handle: String,
        rights: Vec<crate::vfs::workspace::WorkspaceRight>,
    },
    VfsReadData {
        agent_id: String,
        handle: String,
        #[serde(default = "empty_data_args")]
        args: serde_json::Value,
    },
    VfsWriteData {
        agent_id: String,
        handle: String,
        args: serde_json::Value,
    },
    VfsListData {
        agent_id: String,
        handle: String,
    },
    VfsStatData {
        agent_id: String,
        handle: String,
    },
    /// Snapshot of the syscall gate's enforcement counters.
    GateStats,
    /// Read-only introspection of one agent's enforcement state: the
    /// capabilities and namespaces the gate grants it. Answers "what am I
    /// allowed to do?" without side effects.
    AgentInfo {
        agent_id: String,
    },
    /// List the LLM providers registered with the kernel connector — the LLM
    /// backends an agent can be created against and driven through
    /// [`SendMessage`](Self::SendMessage).
    ListProviders,
    /// Store an entry in long-term memory. `category` is the entry's kind:
    /// `fact` (default), `preference`, `procedure`, `project_note`, `lesson`,
    /// `instruction` or the older `learned_pattern`. Without options the entry
    /// is private to the agent, untrusted, and attributed to `import`; see
    /// [`MemoryStoreOptions`].
    MemoryStore {
        agent_id: String,
        content: String,
        #[serde(default)]
        category: Option<String>,
        #[serde(default, flatten)]
        options: MemoryStoreOptions,
    },
    /// Query the memory an agent can see: its own entries, its tenant's global
    /// entries and its current project's. See [`MemoryQueryOptions`] for
    /// filters, listing, and reading one entry with its history.
    MemoryQuery {
        agent_id: String,
        query: String,
        #[serde(default, flatten)]
        options: MemoryQueryOptions,
    },
    /// Change an entry the agent can see. The previous version is kept in
    /// history. An empty `content` leaves the text unchanged, for requests
    /// that only use [`MemoryUpdateOptions`].
    MemoryUpdate {
        agent_id: String,
        fact_id: String,
        content: String,
        #[serde(default, flatten)]
        options: MemoryUpdateOptions,
    },
    /// Retract an entry: it stops being retrievable and is kept in history
    /// with a reason. `erase` in [`MemoryDeleteOptions`] erases it instead.
    MemoryDelete {
        agent_id: String,
        fact_id: String,
        #[serde(default, flatten)]
        options: MemoryDeleteOptions,
    },
    /// Run or manage memory consolidation for the memory an agent can see.
    /// `action` is `run` (default), `proposals`, `apply`, `reject`, `revert`
    /// or `summaries`.
    MemoryConsolidate {
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        /// `run`: report the plan without changing anything.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dry_run: Option<bool>,
        /// `run`: limit the pass to `global`, `agent` or `project:KEY`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
        /// `apply` / `reject`: the proposal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proposal_id: Option<String>,
        /// `apply`: the entry to keep, when the proposal needs a choice.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep: Option<String>,
        /// `revert`: the applied change to undo.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        change_id: Option<String>,
    },
    /// Rebuild all embeddings owned by an agent with the active embedding model.
    MemoryReindex {
        agent_id: String,
    },
    /// Put (insert-or-overwrite) a value into the agent's durable key/value
    /// store (the per-agent `agent_kv` table). `value` is an opaque string —
    /// callers may JSON-encode structured data.
    StoragePut {
        agent_id: String,
        key: String,
        value: String,
    },
    /// Get a value from the agent's key/value store (reply carries
    /// `value: None` when the key is absent).
    StorageGet {
        agent_id: String,
        key: String,
    },
    /// List the keys in the agent's key/value store.
    StorageList {
        agent_id: String,
    },
    /// Inspect bounded active-context usage and durable spill/error counters.
    /// Spill payload content is intentionally not returned.
    ContextPressure {
        agent_id: String,
    },
    /// Delete a key from the agent's key/value store (reply reports whether it
    /// existed).
    StorageDelete {
        agent_id: String,
        key: String,
    },
    /// Capture the agent's current working context under `label` (a point-in-time
    /// snapshot in the `context_snapshots` table). Overwrites an existing label.
    SnapshotContext {
        agent_id: String,
        label: String,
    },
    /// Restore a previously captured snapshot, making it the agent's current
    /// context. Replies with the restored token count (`SnapshotRestored`).
    RestoreSnapshot {
        agent_id: String,
        label: String,
    },
    /// List the snapshot labels stored for an agent, newest first.
    ListSnapshots {
        agent_id: String,
    },
    /// Delete a snapshot by label (reply reports whether it existed).
    DeleteSnapshot {
        agent_id: String,
        label: String,
    },
    /// Negotiate the wire-protocol version. Optional opening handshake: a client
    /// announces the protocol version it speaks; the server replies with
    /// [`SyscallReply::Hello`] (its support window + crate version) when the
    /// client is in range, or a version-appropriate error when incompatible.
    /// Allowed before [`Authenticate`](Syscall::Authenticate) so a client can
    /// check compatibility before presenting credentials. Has no side effects.
    Hello {
        protocol_version: u32,
    },
    /// Authenticate the connection with the server's shared secret. Required as
    /// the first syscall when the server is configured with a token; a no-op
    /// (always accepted) when it is not.
    Authenticate {
        token: String,
    },
    /// Return the versioned, machine-readable request/reply/MCP schemas,
    /// feature identifiers, compatibility behavior, and transport bounds.
    /// Like `Hello`, this is safe before authentication.
    DescribeProtocol,
    /// Prove that a quiet protocol-v2 connection is still responsive and reset
    /// its established idle deadline. Safe before authentication and free of
    /// kernel side effects.
    Ping,
    /// Load an agent package from a TOML manifest (see `crate::agent_package`):
    /// parse + validate, then create the agent through the full admission path
    /// and seed its memory. Replies with the new agent's id (`AgentCreated`).
    /// Running the package's entry prompt is left to the in-process runner.
    LoadPackage {
        manifest_toml: String,
    },
    /// Add or rotate a tenant package publisher's Ed25519 trust root.
    TrustPackageKey {
        publisher: String,
        key_id: String,
        public_key_hex: String,
        valid_from: String,
        #[serde(default)]
        valid_until: Option<String>,
        #[serde(default)]
        supersedes: Option<String>,
    },
    /// Revoke a package trust root. Previously installed artifacts remain
    /// recorded, but fetch, install, and run re-verification fail closed.
    RevokePackageKey {
        key_id: String,
    },
    /// Publish a signed `.agent` archive to the caller's tenant registry.
    PublishPackage {
        archive_hex: String,
    },
    /// Yank a compromised or obsolete package version from resolution.
    YankPackage {
        name: String,
        version: String,
    },
    /// Fetch one non-yanked signed archive.
    FetchPackage {
        name: String,
        version: String,
    },
    /// Search package metadata inside the caller's tenant.
    SearchPackages {
        query: String,
    },
    /// Resolve and transactionally install or upgrade a signed package.
    InstallPackage {
        name: String,
        #[serde(default = "default_package_requirement")]
        requirement: String,
    },
    /// Restore the previous committed version of an installed package.
    RollbackPackage {
        name: String,
    },
    /// Restore the previous committed version only if the currently installed
    /// artifact still matches the operator-reviewed version and digest.
    RollbackPackageExact {
        name: String,
        expected_version: String,
        expected_digest: String,
    },
    /// Remove an installed package when no installed package depends on it.
    RemovePackage {
        name: String,
    },
    /// Remove only the exact installed artifact reviewed by the operator.
    RemovePackageExact {
        name: String,
        expected_version: String,
        expected_digest: String,
    },
    /// List the caller tenant's installed package lock state.
    ListInstalledPackages,
    /// Re-verify and load the installed agent through normal tenant admission.
    RunInstalledPackage {
        name: String,
    },
    /// Read-only node load/health, for distributed placement. Reports how many
    /// agents this kernel node hosts (total + currently running) so a cluster
    /// client can pick the least-loaded node. No side effects.
    NodeInfo,
    /// Sign an operator nonce with the node's durable Ed25519 identity.
    ProveNodeIdentity {
        challenge_hex: String,
    },
    /// Generation-fenced active/draining/quarantined transition.
    SetNodeAvailability {
        availability: crate::cluster_control::NodeAvailability,
        expected_generation: u64,
        reason: String,
    },
    /// Generation-fenced replacement of placement constraint metadata.
    SetNodeProfile {
        profile: crate::cluster_control::NodeProfile,
        expected_generation: u64,
        reason: String,
    },
    /// Read the durable node-control transition/profile audit.
    ListNodeControlAudit {
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    /// Create a one-time authority challenge for admitting a durable node.
    IssueClusterJoinChallenge {
        /// Stable UUID for safe replay after an ambiguous response. Omitted by
        /// legacy clients; the server then creates one for this attempt.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        ttl_seconds: u64,
    },
    /// Register or re-register a node after verifying its challenged identity.
    RegisterClusterMember {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        registration: crate::cluster_control::ClusterMemberRegistration,
        challenge_hex: String,
        signature_hex: String,
        #[serde(default)]
        expected_generation: Option<u64>,
        reason: String,
    },
    /// Stage a bounded replacement application-listener certificate. The
    /// candidate registration must carry a fresh challenged identity proof.
    PrepareClusterMemberCertificateRollout {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        registration: crate::cluster_control::ClusterMemberRegistration,
        challenge_hex: String,
        signature_hex: String,
        expected_generation: u64,
        prepare_ttl_seconds: u64,
        minimum_overlap_seconds: u64,
        reason: String,
    },
    /// Remove an unactivated certificate candidate.
    AbortClusterMemberCertificateRollout {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        node_id: String,
        expected_generation: u64,
        reason: String,
    },
    /// Remove the retired previous certificate after the overlap deadline.
    FinalizeClusterMemberCertificateRollout {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        node_id: String,
        expected_generation: u64,
        reason: String,
    },
    /// Generation-fenced clean leave or terminal identity revocation.
    SetClusterMemberState {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        node_id: String,
        state: crate::cluster_control::ClusterMemberState,
        expected_generation: u64,
        reason: String,
    },
    /// Read one transactionally consistent authority discovery snapshot.
    GetClusterMembership,
    /// Read the durable membership mutation history.
    ListClusterMembershipAudit {
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    /// Read the durable certificate-rollout transition history.
    ListClusterCertificateRolloutAudit {
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    /// Claim an unowned, released, or expired agent ownership record. Replacing
    /// a tombstone or expired lease requires its exact fencing token.
    ClaimClusterAgentOwnership {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        agent_id: String,
        owner_node_id: String,
        ttl_seconds: u64,
        #[serde(default)]
        expected_fencing_token: Option<u64>,
        reason: String,
    },
    /// Renew the exact active owner/token pair without changing its fence.
    RenewClusterAgentOwnership {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        agent_id: String,
        owner_node_id: String,
        fencing_token: u64,
        ttl_seconds: u64,
        reason: String,
    },
    /// Release the exact active owner/token pair and retain its tombstone.
    ReleaseClusterAgentOwnership {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        agent_id: String,
        owner_node_id: String,
        fencing_token: u64,
        reason: String,
    },
    /// Inspect the durable ownership record for one agent.
    GetClusterAgentOwnership {
        agent_id: String,
        /// Ask the authority to reject a released or expired record using its
        /// own clock. Omitted/false preserves the historical inspection API.
        #[serde(default, skip_serializing_if = "is_false")]
        require_active: bool,
    },
    /// Page through the complete durable ownership directory.
    ListClusterAgentOwnerships {
        #[serde(default)]
        after_agent_id: Option<String>,
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    /// Inspect bounded ownership claim/transfer/renew/release evidence.
    ListClusterAgentOwnershipAudit {
        #[serde(default)]
        agent_id: Option<String>,
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    /// Install the highest authority-issued token accepted by this workload
    /// node for one local agent.
    InstallAgentMutationFence {
        agent_id: String,
        cluster_id: String,
        owner_node_id: String,
        authority_term: u64,
        authority_generation: u64,
        fencing_token: u64,
        proof_expires_at: DateTime<Utc>,
        reason: String,
    },
    /// Retire the exact active destination token while retaining its tombstone.
    RetireAgentMutationFence {
        agent_id: String,
        cluster_id: String,
        owner_node_id: String,
        authority_term: u64,
        authority_generation: u64,
        fencing_token: u64,
        proof_expires_at: DateTime<Utc>,
        reason: String,
    },
    /// Inspect one destination's highest accepted mutation fence.
    GetAgentMutationFence {
        agent_id: String,
    },
    /// Inspect bounded destination fence installation/retirement evidence.
    ListAgentMutationFenceAudit {
        #[serde(default)]
        agent_id: Option<String>,
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    /// Execute one existing agent mutation only after the destination verifies
    /// the exact active ownership fence. The nested operation must target the
    /// same agent and must be part of the explicit mutable-agent allowlist.
    FencedAgentMutation {
        agent_id: String,
        proof: AgentMutationFenceProof,
        mutation: Box<Syscall>,
    },
    /// Pull the kernel's operational metrics as a Prometheus text exposition
    /// (format version 0.0.4), rendered from the syscall-gate enforcement
    /// counters, agent counts, system token/api totals, and process uptime.
    /// Read-only; lets an SDK/client scrape metrics over the existing protocol
    /// without an HTTP endpoint. Reply: [`SyscallReply::Metrics`].
    Metrics,
    /// Capture a timestamped live operations view. Tenant credentials receive
    /// only their agents and no global counters/services; trusted system
    /// callers receive the global scheduler/gate snapshot as well.
    OperatorSnapshot,
    /// List the small, versioned set of durable settings that drive live
    /// operator/kernel behavior. System-scoped because values are global.
    ListOperatorTunables,
    /// Compare-and-set a durable live tunable.
    SetOperatorTunable {
        name: String,
        value: u64,
        expected_revision: u64,
    },
    /// Restore the effective value from an earlier applied revision while
    /// still advancing the current revision.
    RollbackOperatorTunable {
        name: String,
        target_revision: u64,
        expected_revision: u64,
    },
    /// Read the durable applied/denied mutation history.
    ListOperatorTunableAudit {
        #[serde(default)]
        name: Option<String>,
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    /// Create a verified, WAL-consistent backup on the server host. The path is
    /// interpreted by the server and is restricted to trusted system
    /// operators because it writes host files.
    CreateStorageBackup {
        backup_root: String,
        name: String,
    },
    /// Preview or enforce retention for verified backups owned by the current
    /// installation. A non-dry-run request requires explicit confirmation.
    EnforceStorageBackupRetention {
        backup_root: String,
        keep_latest: usize,
        max_age_seconds: u64,
        dry_run: bool,
        confirm: bool,
    },
    /// Read automatic backup policy and bounded process-local health. The root
    /// path and failure diagnostic are system-operator information.
    StorageBackupStatus,
    /// Return the versioned, non-secret policy inventory for every supported
    /// SQLite, file, ephemeral, and external data boundary.
    StorageDataInventory,
    /// List the signed run receipts of one agent, oldest first. `since` and
    /// `until` are RFC 3339 bounds on the end of the run.
    ListReceipts {
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// Export one signed run receipt of an agent, selected by receipt id or by
    /// the request id of the turn (exactly one of the two).
    ExportReceipt {
        agent_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    /// Return the installation's receipt-signing public key.
    ReceiptPublicKey,
    /// Irreversibly erase one classified data boundary. This is system-only and
    /// requires an explicit confirmation bit on the wire so a generic client
    /// cannot turn an inspection command into deletion by argument drift.
    EraseData {
        target: DataErasureTarget,
        confirm: bool,
    },
    /// System-scoped service supervisor operations. Tenant credentials cannot
    /// access these until service ownership is tenant-aware.
    ListServices,
    StartService {
        name: String,
    },
    StopService {
        name: String,
    },
    RestartService {
        name: String,
    },
    /// Re-parse and roll out the explicit configured service directory.
    ReloadServices,
    /// Durable service transition/restart history.
    ListServiceHistory {
        #[serde(default)]
        name: Option<String>,
        #[serde(default = "default_tunable_audit_limit")]
        limit: usize,
    },
    // ── Conversation layer (protocol 2; see `conversation.rs`) ──────────
    /// Start a thread: a conversation with an agent. Without `agent_id` a
    /// new agent is created in the caller's tenant.
    ThreadStart {
        #[serde(default)]
        agent_id: Option<String>,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        provider: Option<String>,
        #[serde(default)]
        profile: Option<String>,
    },
    /// Describe a thread, its current turn and its pending server requests.
    ThreadResume {
        thread_id: String,
    },
    /// Fork a thread into a new agent that starts with a copy of the
    /// conversation.
    ThreadFork {
        thread_id: String,
        #[serde(default)]
        title: Option<String>,
    },
    /// Compact a thread's conversation now, between turns: older messages
    /// are spilled losslessly and summarised by the agent's model, optionally
    /// with a focus. Refused while a turn is running.
    ThreadCompact {
        thread_id: String,
        #[serde(default)]
        focus: Option<String>,
    },
    /// List the threads visible to the caller.
    ThreadList,
    /// Start a turn and stream its items on this connection until
    /// `turn_completed`. Steering, interruption and answers are sent from
    /// another authenticated connection.
    TurnStart {
        thread_id: String,
        turn_id: String,
        input: String,
        #[serde(default)]
        mode: crate::conversation::TurnMode,
        #[serde(default)]
        client: crate::conversation::ClientCapabilities,
        /// Run the turn in dry-run mode: read-only tools execute, every
        /// other call is judged by the gate and not executed.
        #[serde(default)]
        dry_run: bool,
    },
    /// Re-attach to a turn after a lost connection and stream the items
    /// after `after_sequence`.
    TurnAttach {
        thread_id: String,
        turn_id: String,
        #[serde(default)]
        after_sequence: Option<u64>,
    },
    /// Queue a user message for the running turn.
    TurnSteer {
        thread_id: String,
        turn_id: String,
        text: String,
    },
    /// Stop the running or waiting turn.
    TurnInterrupt {
        thread_id: String,
        turn_id: String,
    },
    /// Status of the thread's current or most recent turn.
    TurnStatus {
        thread_id: String,
    },
    /// Answer a server-initiated request (user question, tool approval or
    /// plan approval). Only the user who started the turn, an administrator
    /// of its tenant, or the trusted system operator may answer.
    ServerRequestAnswer {
        thread_id: String,
        request_id: String,
        answer: crate::conversation::ServerRequestAnswer,
    },
    /// List a thread's session documents.
    ThreadFilesList {
        thread_id: String,
    },
    /// Read one session document.
    ThreadFilesRead {
        thread_id: String,
        name: String,
    },
    /// List a thread's live session approval rules. Rules are created only
    /// by answering a `tool_approval` request with `approve_session`.
    ApprovalRulesList {
        thread_id: String,
    },
    /// Revoke one session approval rule of a thread, effective at once.
    ApprovalRuleRevoke {
        thread_id: String,
        rule_id: String,
    },
    /// List the file checkpoints of the thread's conversation. Only the
    /// thread's owner, a tenant administrator or the system operator.
    ThreadCheckpointsList {
        thread_id: String,
    },
    /// Rewind the thread's workspace files and/or conversation to just
    /// before checkpoint `to` (default: the start of the latest turn).
    ThreadRewind {
        thread_id: String,
        #[serde(default)]
        to: Option<u64>,
        #[serde(default)]
        scope: crate::file_checkpoints::RewindScope,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        preview: bool,
    },
    /// Undo the thread's latest checkpointed step (files).
    ThreadUndo {
        thread_id: String,
        #[serde(default)]
        force: bool,
        #[serde(default)]
        preview: bool,
    },
    /// What the syscall gate would do with one tool call of the thread's
    /// agent. Nothing executes, no approval is consumed, nothing is counted.
    ThreadDryRunTool {
        thread_id: String,
        tool: String,
        #[serde(default)]
        arguments: serde_json::Value,
    },
    /// The skills that apply to the thread's agent.
    ThreadSkillsList {
        thread_id: String,
    },
    /// Enable or disable a skill that applies to the thread's agent. A
    /// global or project skill needs a tenant administrator.
    ThreadSkillSet {
        thread_id: String,
        name: String,
        #[serde(default)]
        scope: Option<String>,
        enabled: bool,
    },
}

/// A short, serializable view of an agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSummary {
    pub id: String,
    pub name: String,
    pub state: String,
}

/// A short, serializable view of a registered LLM provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderSummary {
    pub id: String,
    pub name: String,
    pub provider_type: String,
    pub available: bool,
    #[serde(default)]
    pub circuit_open: bool,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub capabilities: crate::connector::ProviderCapabilities,
    #[serde(default)]
    pub routing_policy: crate::connector::ProviderRoutingPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sampled_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_duration_ms: Option<u64>,
    #[serde(default)]
    pub probe_timed_out: bool,
}

/// A short, serializable view of a long-term-memory fact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FactSummary {
    pub id: String,
    pub content: String,
    pub category: String,
    /// The full entry with its provenance (no embedding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<Fact>,
    /// Rank score of a query result, 0 to 1000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    /// Archived versions, oldest first; present when one entry was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Vec<crate::context::MemoryHistoryEntry>>,
}

impl FactSummary {
    fn of(mut fact: Fact) -> Self {
        fact.embedding = None;
        Self {
            id: fact.id.to_string(),
            content: fact.content.clone(),
            category: format!("{:?}", fact.category),
            entry: Some(fact),
            score: None,
            history: None,
        }
    }
}

/// Optional fields of [`Syscall::MemoryStore`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryStoreOptions {
    /// `agent` (default), `global`, `project` (the agent's current project)
    /// or `project:KEY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Confidence from 0 to 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<u8>,
    /// The caller asserts the user stated this: the entry is trusted with
    /// source `user`. The assertion is the authenticated client's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_stated: Option<bool>,
    /// An exported entry to import instead of `content`. It is stored with
    /// source `import`, untrusted unless `trusted` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_entry: Option<serde_json::Value>,
    /// With `import_entry`: mark the imported entry trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted: Option<bool>,
}

/// Optional fields of [`Syscall::MemoryQuery`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryQueryOptions {
    /// Kinds to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kinds: Option<Vec<String>>,
    /// Scopes to search; the default is global, current project and own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    /// Lowest confidence to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_confidence: Option<u8>,
    /// Whether untrusted entries are returned (default true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_untrusted: Option<bool>,
    /// Most entries to return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Read this one entry with its history instead of searching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fact_id: Option<String>,
    /// List entries newest first instead of ranking them against `query`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<bool>,
}

/// Optional fields of [`Syscall::MemoryUpdate`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryUpdateOptions {
    /// New confidence from 0 to 100.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<u8>,
    /// Mark the entry confirmed by the user, making it trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<bool>,
    /// Restore this archived version as the live entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_history_id: Option<i64>,
    /// The caller asserts the user made this edit: the new text is a trusted
    /// user statement. Otherwise a text change makes the entry untrusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_stated: Option<bool>,
}

/// Optional fields of [`Syscall::MemoryDelete`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryDeleteOptions {
    /// Why the entry is retracted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Irreversibly erase the entry and its history, recording a deletion
    /// receipt, instead of retracting it. Only the owning agent's entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erase: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerationCheckpointSummary {
    pub id: String,
    pub agent_id: String,
    pub version: u32,
    pub provider_id: String,
    pub model_id: String,
    pub created_at: String,
    pub expires_at: String,
}

/// Ordered events emitted by [`Syscall::SendMessageStream`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum MessageStreamEvent {
    Started,
    Token {
        delta: String,
    },
    ToolCallStarted {
        name: String,
    },
    ToolCallCompleted {
        name: String,
    },
    ContextPressure {
        active_tokens: u32,
        budget_tokens: u32,
        evicted_messages: usize,
        spill_key: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorAgentSnapshot {
    pub id: String,
    pub name: String,
    pub state: String,
    pub priority: u8,
    pub scheduler_state: String,
    pub sandbox_active: bool,
    pub capabilities: Vec<String>,
    pub namespaces: Vec<u64>,
    #[serde(default)]
    pub namespace_details: Vec<OperatorNamespaceSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<OperatorCgroupSnapshot>,
    #[serde(default)]
    pub gate_decisions: crate::syscall_gate::GateStats,
    pub checkpoint_count: usize,
    pub context_pressure: ContextPressureStats,
    pub latest_usage: Option<crate::context::UsageRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorNamespaceSnapshot {
    pub id: u64,
    pub kind: String,
    pub parent: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorCgroupSnapshot {
    pub id: u64,
    pub scope: String,
    pub tokens_per_minute_limit: u64,
    pub concurrent_tool_limit: u32,
    pub context_token_limit: u64,
    pub agent_limit: u32,
    pub active_tool_calls: u32,
    pub context_tokens: u64,
    pub agent_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorPackageSnapshot {
    pub agent_id: String,
    pub tenant_id: String,
    pub name: String,
    pub provider: String,
    pub profile: String,
    pub loaded_at: String,
    pub agent_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorServiceSnapshot {
    pub name: String,
    pub state: String,
    pub agent_id: Option<String>,
    pub restart_count: u32,
    pub last_exit_code: Option<i32>,
    #[serde(default)]
    pub desired_running: bool,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub healthy: bool,
    #[serde(default)]
    pub restart_exhausted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_restart_at: Option<String>,
    #[serde(default)]
    pub last_transition_at: String,
}

/// Timestamped remote operations view. `system_metrics` and `services` are
/// absent for tenant-bound callers to avoid leaking global population/activity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorSnapshot {
    pub captured_at: String,
    pub consistency: String,
    pub scope: String,
    pub kernel_version: String,
    pub protocol_version: u32,
    pub agents: Vec<OperatorAgentSnapshot>,
    #[serde(default)]
    pub total_visible_agents: usize,
    #[serde(default)]
    pub agents_truncated: bool,
    pub providers: Vec<ProviderSummary>,
    #[serde(default)]
    pub packages: Vec<OperatorPackageSnapshot>,
    #[serde(default)]
    pub scoped_gate_decisions: crate::syscall_gate::GateStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunables: Option<Vec<crate::operator_control::OperatorTunable>>,
    pub services: Option<Vec<OperatorServiceSnapshot>>,
    pub system_metrics: Option<crate::metrics::MetricsSnapshot>,
    pub global_spend_usd: Option<f64>,
}

/// Stable, machine-readable error categories on the public wire. New detail
/// may be added to a category without forcing clients to parse prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireErrorCode {
    AuthenticationRequired,
    AuthenticationFailed,
    AuthorizationDenied,
    InvalidRequest,
    InvalidArgument,
    NotFound,
    PermissionDenied,
    QuotaExceeded,
    SandboxDenied,
    Conflict,
    Unavailable,
    Timeout,
    Cancelled,
    IncompatibleVersion,
    Provider,
    Lifecycle,
    Internal,
}

impl WireErrorCode {
    /// Classify a legacy prose error into a stable code and retry hint.
    pub fn classify(message: &str) -> (Self, bool) {
        let message = message.to_ascii_lowercase();
        if message == AUTHORIZATION_DENIED {
            // Foreign and absent resources deliberately share this safe
            // non-oracle message. Preserve the authorization category instead
            // of allowing the phrase "not found" to misclassify it.
            (Self::AuthorizationDenied, false)
        } else if message.contains("incompatible wire-protocol") {
            (Self::IncompatibleVersion, false)
        } else if message.contains("authentication required") {
            (Self::AuthenticationRequired, false)
        } else if message.contains("authentication failed") {
            (Self::AuthenticationFailed, false)
        } else if message.contains("authorization denied") {
            (Self::AuthorizationDenied, false)
        } else if message.contains("primary provider tool incompatibility") {
            (Self::Provider, false)
        } else if message.contains("bad request") {
            (Self::InvalidRequest, false)
        } else if message.contains("invalid agent id") || message.contains("invalid ") {
            (Self::InvalidArgument, false)
        } else if message.contains("clone requires")
            || message.contains("clone parent has an active or queued turn")
            || message.contains("clone parent has live tool execution")
            || message.contains("clone parent has an incompatible")
            || message.contains("clone does not inherit an active generation checkpoint")
        {
            (Self::Lifecycle, false)
        } else if (message.contains("clone parent") && message.contains("changed during creation"))
            || message.contains("clone child creation is still pending")
        {
            (Self::Conflict, true)
        } else if message
            .contains("authority operation_id is already committed with a different command")
        {
            (Self::Conflict, false)
        } else if message.contains("mutation fence")
            || message.contains("destination fence")
            || message.contains("ownership fence")
        {
            // Callers must refresh authority/destination ownership evidence;
            // replaying an older route unchanged can never be admitted.
            (Self::Conflict, true)
        } else if message.contains("sandbox") {
            (Self::SandboxDenied, false)
        } else if message.contains("unavailable") || message.contains("not registered") {
            // Check availability before quota/provider keywords: for example,
            // "durable provider rate-limit accounting is unavailable" is an
            // infrastructure failure, not proof that a quota was exceeded.
            (Self::Unavailable, true)
        } else if message.contains("database or disk is full") || message.contains("disk full") {
            // SQLite reports ENOSPC as SQLITE_FULL. Once an operator restores
            // capacity, the unchanged request can be retried safely.
            (Self::Unavailable, true)
        } else if message.contains("database is locked")
            || message.contains("database table is locked")
        {
            // A bounded SQLite busy timeout has elapsed. Surface contention as
            // a retryable conflict instead of an opaque internal failure.
            (Self::Conflict, true)
        } else if message.contains("cancel") {
            // Rate-limit cancellation messages also contain "admission"; keep
            // this ahead of quota classification.
            (Self::Cancelled, false)
        } else if message.contains("concurrency semaphore closed") {
            (Self::Unavailable, true)
        } else if message.contains("cgroup membership changed") {
            (Self::Conflict, true)
        } else if message.contains("rate-limit guard")
            || message.contains("rate-limit reservation cannot")
        {
            // Guard lifecycle violations are local programming/invariant
            // errors, not provider outages or exhausted quota.
            (Self::Internal, false)
        } else if message.contains("request estimate") && message.contains("tpm limit") {
            // Waiting for a new epoch cannot make one request smaller than its
            // configured ceiling. Retrying unchanged is not useful.
            (Self::QuotaExceeded, false)
        } else if message.contains("quota exceeded")
            || message.contains("quota exhausted")
            || message.contains("context storage pressure")
            || message.contains("budget exceeded")
            || message.contains("budget exhausted")
            || message.contains("queue is full")
            || message.contains("rate limit exceeded")
            || message.contains("rate-limit exceeded")
        {
            (Self::QuotaExceeded, true)
        } else if message.contains("timeout") || message.contains("timed out") {
            (Self::Timeout, true)
        } else if message.contains("partial provider stream") {
            // Output is already visible. Retrying would duplicate content even
            // if the underlying provider transport later recovers.
            (Self::Provider, false)
        } else if message.contains("provider") || message.contains("connector") {
            (Self::Provider, true)
        } else if message.contains("not found") || message.contains("unknown agent") {
            (Self::NotFound, false)
        } else if message.contains("permission") || message.contains("denied") {
            (Self::PermissionDenied, false)
        } else if message.contains("transition")
            || message.contains("paused")
            || message.contains("stopped")
        {
            (Self::Lifecycle, false)
        } else if message.contains("agent") && message.contains("already exists") {
            // Retrying the same exact-id creation cannot succeed while the
            // durable destination record exists.
            (Self::Conflict, false)
        } else if message.contains("busy")
            || message.contains("conflict")
            || message.contains("already")
            || message.contains("claimed")
        {
            (Self::Conflict, true)
        } else {
            (Self::Internal, false)
        }
    }
}

/// The kernel's reply to a [`Syscall`].
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SyscallReply {
    AgentCloned {
        result: crate::cloning::CloneResult,
    },
    TenantCreated {
        id: String,
    },
    Tenants {
        tenants: Vec<crate::auth::Tenant>,
    },
    TenantRevoked {
        existed: bool,
    },
    UserCreated {
        id: String,
    },
    Users {
        users: Vec<crate::auth::User>,
    },
    UserRevoked {
        existed: bool,
    },
    ApiKeyIssued {
        key_id: String,
        key: String,
    },
    ApiKeys {
        keys: Vec<crate::auth::ApiKeyDescriptor>,
    },
    ApiKeyRevoked {
        existed: bool,
    },
    AgentCreated {
        id: String,
    },
    Agents {
        agents: Vec<AgentSummary>,
    },
    /// Lifecycle state returned by pause/resume/stop/kill/status/wait.
    AgentStatus {
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        checkpoint_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resumed_content: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resumed_tool_calls: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resumed_tokens: Option<u32>,
    },
    GenerationCheckpoints {
        checkpoints: Vec<GenerationCheckpointSummary>,
    },
    GenerationCheckpointDeleted {
        existed: bool,
    },
    Message {
        content: String,
        tool_calls: usize,
        tokens: u32,
    },
    /// One ordered frame in a live message stream.
    StreamEvent {
        request_id: String,
        sequence: u64,
        event: MessageStreamEvent,
    },
    /// Terminal successful frame for a live message stream.
    StreamCompleted {
        request_id: String,
        content: String,
        tool_calls: usize,
        tokens: u32,
    },
    /// Terminal failed/cancelled frame for a live message stream.
    StreamFailed {
        request_id: String,
        code: WireErrorCode,
        message: String,
        retryable: bool,
    },
    /// Whether an exact active request accepted a cancellation signal.
    RequestCancellation {
        request_id: String,
        accepted: bool,
    },
    ToolResult {
        data: serde_json::Value,
    },
    VfsMounts {
        view: crate::vfs::VfsMountView,
    },
    VfsOpened {
        handle: crate::vfs::VfsHandle,
    },
    VfsClosed,
    VfsDataOpened {
        handle: crate::vfs::data::DataHandle,
    },
    VfsNamespaceMounts {
        view: crate::vfs::mounts::NamespaceMountView,
    },
    WorkspaceOpened {
        handle: crate::vfs::workspace::WorkspaceHandle,
    },
    WorkspaceRead {
        chunk: crate::vfs::workspace::WorkspaceRead,
    },
    WorkspaceWritten {
        written_bytes: u64,
    },
    WorkspaceStat {
        metadata: crate::vfs::workspace::WorkspaceStat,
    },
    GateStats {
        allowed: u64,
        denied_capability: u64,
        denied_mac: u64,
        denied_approval: u64,
        denied_cgroup: u64,
        denied_namespace: u64,
        denied_unknown: u64,
        audited: u64,
    },
    /// Read-only enforcement state for one agent (reply to [`Syscall::AgentInfo`]).
    AgentInfo {
        pid: u64,
        capabilities: Vec<String>,
        namespaces: Vec<u64>,
    },
    /// The LLM providers registered with the kernel (reply to [`Syscall::ListProviders`]).
    Providers {
        providers: Vec<ProviderSummary>,
    },
    /// A fact was stored (reply to [`Syscall::MemoryStore`]); carries its id.
    MemoryStored {
        id: String,
    },
    /// Facts matching a memory query (reply to [`Syscall::MemoryQuery`]).
    Memory {
        facts: Vec<FactSummary>,
    },
    /// Whether an agent-owned fact was updated.
    MemoryUpdated {
        updated: bool,
    },
    /// Whether an agent-owned fact was deleted.
    MemoryDeleted {
        deleted: bool,
    },
    /// Number of agent-owned facts whose embeddings were rebuilt.
    MemoryReindexed {
        count: usize,
    },
    /// A thread's live session approval rules (reply to
    /// [`Syscall::ApprovalRulesList`]).
    ApprovalRules {
        rules: Vec<crate::syscall_gate::ApprovalRule>,
    },
    /// Whether the thread held the revoked rule (reply to
    /// [`Syscall::ApprovalRuleRevoke`]).
    ApprovalRuleRevoked {
        revoked: bool,
    },
    /// Result of a [`Syscall::MemoryConsolidate`] action: a consolidation
    /// report, a list of proposals, an applied change, or pass summaries.
    MemoryConsolidation {
        result: serde_json::Value,
    },
    /// A value was written to the key/value store (reply to [`Syscall::StoragePut`]).
    StorageOk,
    /// A value read from the key/value store (reply to [`Syscall::StorageGet`]);
    /// `None` when the key is absent.
    StorageValue {
        value: Option<String>,
    },
    /// The keys in an agent's key/value store (reply to [`Syscall::StorageList`]).
    StorageKeys {
        keys: Vec<String>,
    },
    /// Non-sensitive context-pressure counters for one tenant-scoped agent.
    ContextPressure {
        stats: ContextPressureStats,
    },
    /// Whether the deleted key existed (reply to [`Syscall::StorageDelete`]).
    StorageDeleted {
        existed: bool,
    },
    /// A snapshot was captured (reply to [`Syscall::SnapshotContext`]).
    SnapshotSaved,
    /// A snapshot was restored and is now the agent's current context (reply to
    /// [`Syscall::RestoreSnapshot`]); carries the restored context's token count.
    SnapshotRestored {
        tokens: u32,
    },
    /// The snapshot labels stored for an agent (reply to [`Syscall::ListSnapshots`]).
    Snapshots {
        labels: Vec<String>,
    },
    /// Whether the deleted snapshot existed (reply to [`Syscall::DeleteSnapshot`]).
    SnapshotDeleted {
        existed: bool,
    },
    /// Protocol negotiation succeeded (reply to a compatible [`Syscall::Hello`]).
    /// Reports the server's supported wire-protocol window and crate version so
    /// the client can record what it negotiated.
    Hello {
        /// The newest wire-protocol version the server speaks ([`PROTOCOL_VERSION`]).
        protocol_version: u32,
        /// The oldest wire-protocol version the server still accepts.
        min_protocol_version: u32,
        /// The server's crate version (`CARGO_PKG_VERSION`), informational.
        server_version: String,
        /// Fine-grained stable capabilities available on this server.
        #[serde(default)]
        features: Vec<String>,
    },
    /// Prompt response to [`Syscall::Ping`].
    Pong,
    /// The connection is authenticated (reply to [`Syscall::Authenticate`]).
    Authenticated,
    /// Machine-readable public protocol contract.
    ProtocolDescription {
        description: crate::wire_contract::ProtocolDescription,
    },
    /// A trust root was added, rotated, or revoked.
    PackageKeyUpdated,
    /// A signed artifact was published.
    PackagePublished {
        package: crate::package::PackageSummary,
    },
    /// A signed artifact fetched from the tenant registry.
    PackageArchive {
        archive_hex: String,
    },
    /// Tenant-scoped package search results.
    Packages {
        packages: Vec<crate::package::PackageSummary>,
    },
    /// Transactional install, upgrade, or rollback result.
    PackageInstalled {
        package: crate::package::InstalledPackage,
    },
    /// Installed package state.
    InstalledPackages {
        packages: Vec<crate::package::InstalledPackage>,
    },
    /// A package version was yanked or an installation was removed.
    PackageMutationComplete,
    /// Node load/health (reply to [`Syscall::NodeInfo`]).
    NodeInfo {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        control: Option<crate::cluster_control::NodeControlStatus>,
        agent_count: usize,
        running_agents: usize,
        live_agents: usize,
        queued_agents: usize,
        paused_agents: usize,
        stopped_agents: usize,
        active_turns: usize,
        waiting_turns: usize,
        turn_capacity: usize,
        llm_requests_in_flight: usize,
        llm_requests_waiting: usize,
        llm_core_capacity: usize,
    },
    /// Signed proof that the server possesses the durable node private key.
    NodeIdentityProof {
        node_id: String,
        fingerprint: String,
        public_key: String,
        signature_hex: String,
    },
    /// Current node-control state after a successful fenced mutation.
    NodeControlUpdated {
        control: crate::cluster_control::NodeControlStatus,
    },
    /// Durable node-control audit entries.
    NodeControlAudit {
        entries: Vec<crate::cluster_control::NodeControlAudit>,
    },
    /// One-time authority challenge for a node join.
    ClusterJoinChallenge {
        challenge: crate::cluster_control::ClusterJoinChallenge,
    },
    /// Membership record after a successful join/leave/revocation.
    ClusterMemberUpdated {
        member: crate::cluster_control::ClusterMember,
    },
    /// Member and optional live rollout after a successful staged mutation.
    ClusterCertificateRolloutUpdated {
        member: crate::cluster_control::ClusterMember,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rollout: Option<crate::cluster_control::ClusterCertificateRollout>,
    },
    /// Atomic authority discovery view.
    ClusterMembership {
        membership: crate::cluster_control::ClusterMembershipSnapshot,
    },
    /// Durable membership audit entries.
    ClusterMembershipAudit {
        entries: Vec<crate::cluster_control::ClusterMembershipAudit>,
    },
    /// Durable certificate-rollout audit entries.
    ClusterCertificateRolloutAudit {
        entries: Vec<crate::cluster_control::ClusterCertificateRolloutAudit>,
    },
    /// Durable authority ownership record after a claim/renew/release, or an
    /// optional record for an explicit lookup.
    ClusterAgentOwnership {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ownership: Option<crate::cluster_control::ClusterAgentOwnership>,
    },
    /// Stable page from the durable authority ownership directory.
    ClusterAgentOwnerships {
        ownerships: Vec<crate::cluster_control::ClusterAgentOwnership>,
    },
    /// Durable ownership mutation audit entries.
    ClusterAgentOwnershipAudit {
        entries: Vec<crate::cluster_control::ClusterAgentOwnershipAudit>,
    },
    /// Destination-side highest accepted mutation token or retirement tombstone.
    AgentMutationFence {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fence: Option<crate::cluster_control::AgentMutationFence>,
    },
    /// Durable destination fence installation/retirement evidence.
    AgentMutationFenceAudit {
        entries: Vec<crate::cluster_control::AgentMutationFenceAudit>,
    },
    /// The kernel's operational metrics (reply to [`Syscall::Metrics`]). Carries
    /// the rendered Prometheus text exposition plus a couple of the headline
    /// numbers as structured fields, so a client can use either form.
    Metrics {
        /// The full `text/plain; version=0.0.4` Prometheus exposition.
        prometheus: String,
        /// Total agents the kernel hosts (also present in `prometheus`).
        agent_count: usize,
        /// System-wide tokens consumed (also present in `prometheus`).
        tokens_consumed: u64,
    },
    OperatorSnapshot {
        snapshot: Box<OperatorSnapshot>,
    },
    OperatorTunables {
        tunables: Vec<crate::operator_control::OperatorTunable>,
    },
    OperatorTunable {
        tunable: crate::operator_control::OperatorTunable,
    },
    OperatorTunableAudit {
        entries: Vec<crate::operator_control::OperatorTunableAudit>,
    },
    /// A verified storage backup was atomically published.
    StorageBackupCreated {
        manifest: crate::storage::BackupManifest,
    },
    /// Result of a safe backup-retention preview or confirmed pass.
    StorageBackupRetention {
        report: crate::storage::BackupRetentionReport,
    },
    /// Current automatic backup policy and bounded health.
    StorageBackupStatus {
        maintenance: crate::storage::BackupMaintenanceStatus,
    },
    /// Versioned data ownership, sensitivity, retention, protection, backup,
    /// and deletion policy. Contains policy metadata only.
    StorageDataInventory {
        inventory: crate::data_inventory::StorageDataInventory,
    },
    /// Index rows of an agent's signed run receipts.
    Receipts {
        receipts: Vec<crate::receipt::ReceiptListEntry>,
    },
    /// One signed run receipt: the canonical JSON envelope, verifiable offline
    /// with the installation's public key.
    Receipt {
        envelope: String,
    },
    /// The receipt-signing public key as its JSON key file.
    ReceiptPublicKey {
        public_key: String,
    },
    /// Privacy-safe durable proof of a committed erasure. `None` means the
    /// requested subject already had no classified durable or live state.
    DataErased {
        receipt: Option<crate::context::DeletionReceipt>,
    },
    Services {
        services: Vec<crate::init_system::ServiceRuntimeInfo>,
    },
    Service {
        service: crate::init_system::ServiceRuntimeInfo,
    },
    ServiceConfigurationReloaded {
        boot_order: Vec<String>,
    },
    ServiceHistory {
        entries: Vec<crate::init_system::ServiceHistoryEntry>,
    },
    /// One thread.
    Thread {
        thread: crate::conversation::ThreadInfo,
    },
    /// The caller's threads.
    Threads {
        threads: Vec<crate::conversation::ThreadInfo>,
    },
    /// What a `thread_compact` did.
    ThreadCompacted {
        report: crate::execution::CompactionReport,
    },
    /// One sequenced item of a turn stream.
    TurnItem {
        thread_id: String,
        turn_id: String,
        sequence: u64,
        item: crate::conversation::TurnItem,
    },
    /// Sent on an otherwise silent turn stream so a waiting client does not
    /// time out. Carries no sequence number.
    TurnKeepalive {
        thread_id: String,
        turn_id: String,
    },
    /// Whether a steering message or interrupt reached the turn.
    TurnControl {
        accepted: bool,
    },
    /// Status of a thread's current or most recent turn.
    TurnStatus {
        turn: Option<crate::conversation::TurnStatus>,
    },
    /// A server request was resolved by this answer.
    ServerRequestAnswered {
        request_id: String,
        resolution: String,
    },
    /// A thread's session documents.
    ThreadFiles {
        files: Vec<crate::conversation::ThreadFile>,
    },
    /// One session document.
    ThreadFile {
        file: crate::conversation::ThreadFile,
        content: String,
    },
    /// A thread's file checkpoints, oldest first.
    ThreadCheckpoints {
        checkpoints: Vec<crate::file_checkpoints::CheckpointSummary>,
    },
    /// What a rewind or undo did.
    ThreadRewound {
        report: crate::file_checkpoints::RewindReport,
    },
    /// The gate's verdict on a tool call that was not executed.
    ToolDryRun {
        verdict: serde_json::Value,
    },
    /// The skills that apply to a thread's agent.
    ThreadSkills {
        skills: Vec<crate::conversation::ThreadSkill>,
    },
    /// One skill after a change.
    ThreadSkill {
        skill: crate::conversation::ThreadSkill,
    },
    /// Any error is surfaced to the caller rather than dropping the connection.
    Error {
        message: String,
    },
    /// Public wire error with a stable category and retry hint. The legacy
    /// `Error` variant remains an internal/compatibility representation and is
    /// converted to this form before a server reply is serialized.
    TypedError {
        code: WireErrorCode,
        message: String,
        retryable: bool,
    },
}

fn redact_debug_fields(value: &mut serde_json::Value, fields: &[&str]) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    for field in fields {
        if object.contains_key(*field) {
            object.insert((*field).to_string(), serde_json::json!("[REDACTED]"));
        }
    }
}

impl std::fmt::Debug for Syscall {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut value =
            serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!("<unserializable>"));
        let fields: &[&str] = match self {
            Self::Authenticate { .. } => &["token"],
            Self::SendMessage { .. } | Self::SendMessageStream { .. } => &["message"],
            Self::CallTool { .. }
            | Self::VfsInvoke { .. }
            | Self::VfsReadData { .. }
            | Self::VfsWriteData { .. } => &["args"],
            Self::VfsWriteWorkspace { .. } => &["data_base64"],
            Self::MemoryStore { .. } => &["content", "import_entry"],
            Self::MemoryUpdate { .. } => &["content"],
            Self::StoragePut { .. } => &["value"],
            Self::LoadPackage { .. } => &["manifest_toml"],
            Self::PublishPackage { .. } => &["archive_hex"],
            Self::FencedAgentMutation { .. } => &["mutation"],
            Self::TurnStart { .. } => &["input"],
            Self::TurnSteer { .. } => &["text"],
            Self::ServerRequestAnswer { .. } => &["answer"],
            Self::ThreadDryRunTool { .. } => &["arguments"],
            _ => &[],
        };
        redact_debug_fields(&mut value, fields);
        formatter.debug_tuple("Syscall").field(&value).finish()
    }
}

impl std::fmt::Debug for SyscallReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut value =
            serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!("<unserializable>"));
        let fields: &[&str] = match self {
            Self::ApiKeyIssued { .. } => &["key"],
            Self::Message { .. } | Self::StreamCompleted { .. } => &["content"],
            Self::StreamEvent { .. } => &["event"],
            Self::ToolResult { .. } => &["data"],
            Self::WorkspaceRead { .. } => &["chunk"],
            Self::Memory { .. } => &["facts"],
            Self::StorageValue { .. } => &["value"],
            Self::PackageArchive { .. } => &["archive_hex"],
            Self::TurnItem { .. } => &["item"],
            Self::ThreadFile { .. } => &["content"],
            Self::Thread { .. } => &["thread"],
            Self::Threads { .. } => &["threads"],
            _ => &[],
        };
        redact_debug_fields(&mut value, fields);
        formatter.debug_tuple("SyscallReply").field(&value).finish()
    }
}

impl SyscallReply {
    fn into_public_wire(self, negotiated_version: u32) -> Self {
        match self {
            Self::TypedError { message, .. } if negotiated_version < 2 => Self::Error { message },
            Self::Error { message } if negotiated_version >= 2 => {
                let (code, retryable) = WireErrorCode::classify(&message);
                Self::TypedError {
                    code,
                    message,
                    retryable,
                }
            }
            reply => reply,
        }
    }
}

const AUTHORIZATION_DENIED: &str = "resource not found or access denied";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessLevel {
    ReadOnly,
    User,
    Admin,
    /// Trusted local/open-server or shared-secret operator only. Tenant-bound
    /// principals cannot read global counters until tenant-scoped equivalents
    /// exist, even when their role is Admin.
    System,
}

fn role_allows(role: Role, required: AccessLevel) -> bool {
    match required {
        AccessLevel::ReadOnly => true,
        AccessLevel::User => matches!(role, Role::User | Role::Admin),
        AccessLevel::Admin => matches!(role, Role::Admin),
        AccessLevel::System => false,
    }
}

fn syscall_policy(call: &Syscall) -> (AccessLevel, &'static str, Option<&str>) {
    match call {
        Syscall::CreateTenant { .. } => (AccessLevel::System, "auth.tenant.create", None),
        Syscall::ListTenants => (AccessLevel::System, "auth.tenant.list", None),
        Syscall::RevokeTenant { .. } => (AccessLevel::System, "auth.tenant.revoke", None),
        Syscall::CreateUser { .. } => (AccessLevel::Admin, "auth.user.create", None),
        Syscall::ListUsers => (AccessLevel::Admin, "auth.user.list", None),
        Syscall::RevokeUser { .. } => (AccessLevel::Admin, "auth.user.revoke", None),
        Syscall::IssueApiKey { .. } => (AccessLevel::Admin, "auth.api_key.issue", None),
        Syscall::ListApiKeys => (AccessLevel::Admin, "auth.api_key.list", None),
        Syscall::RevokeApiKey { .. } => (AccessLevel::Admin, "auth.api_key.revoke", None),
        Syscall::CreateUserForTenant { .. } => (AccessLevel::System, "auth.user.create", None),
        Syscall::ListUsersForTenant { .. } => (AccessLevel::System, "auth.user.list", None),
        Syscall::IssueApiKeyForTenant { .. } => (AccessLevel::System, "auth.api_key.issue", None),
        Syscall::ListApiKeysForTenant { .. } => (AccessLevel::System, "auth.api_key.list", None),
        Syscall::CreateAgent { .. } => (AccessLevel::User, "agent.create", None),
        Syscall::CloneAgent { agent_id, .. } => (AccessLevel::User, "agent.clone", Some(agent_id)),
        Syscall::ListAgents => (AccessLevel::ReadOnly, "agent.list", None),
        Syscall::PauseAgent { agent_id } => (AccessLevel::User, "agent.pause", Some(agent_id)),
        Syscall::ResumeAgent { agent_id } => (AccessLevel::User, "agent.resume", Some(agent_id)),
        Syscall::StopAgent { agent_id } => (AccessLevel::User, "agent.stop", Some(agent_id)),
        Syscall::KillAgent { agent_id } => (AccessLevel::Admin, "agent.kill", Some(agent_id)),
        Syscall::GetAgentStatus { agent_id } => {
            (AccessLevel::ReadOnly, "agent.status", Some(agent_id))
        }
        Syscall::WaitAgent { agent_id, .. } => {
            (AccessLevel::ReadOnly, "agent.wait", Some(agent_id))
        }
        Syscall::ListGenerationCheckpoints { agent_id } => {
            (AccessLevel::ReadOnly, "checkpoint.list", Some(agent_id))
        }
        Syscall::ResumeGenerationCheckpoint { agent_id, .. } => {
            (AccessLevel::User, "checkpoint.resume", Some(agent_id))
        }
        Syscall::DeleteGenerationCheckpoint { agent_id, .. } => {
            (AccessLevel::User, "checkpoint.delete", Some(agent_id))
        }
        Syscall::SendMessage { agent_id, .. } => {
            (AccessLevel::User, "agent.send_message", Some(agent_id))
        }
        Syscall::SendMessageStream { agent_id, .. } => (
            AccessLevel::User,
            "agent.send_message_stream",
            Some(agent_id),
        ),
        Syscall::CancelRequest { agent_id, .. } => {
            (AccessLevel::User, "agent.cancel_request", Some(agent_id))
        }
        Syscall::CallTool { agent_id, .. } => {
            (AccessLevel::User, "agent.call_tool", Some(agent_id))
        }
        Syscall::VfsMounts { agent_id } => (AccessLevel::ReadOnly, "vfs.mounts", Some(agent_id)),
        Syscall::VfsOpen { agent_id, .. } => (AccessLevel::User, "vfs.open", Some(agent_id)),
        Syscall::VfsInvoke { agent_id, .. } => {
            (AccessLevel::User, "agent.call_tool", Some(agent_id))
        }
        Syscall::VfsClose { agent_id, .. } => (AccessLevel::User, "vfs.close", Some(agent_id)),
        Syscall::VfsOpenData { agent_id, .. } => {
            (AccessLevel::User, "vfs.data.open", Some(agent_id))
        }
        Syscall::VfsDupData { agent_id, .. } => (AccessLevel::User, "vfs.data.dup", Some(agent_id)),
        Syscall::VfsReadData { agent_id, .. }
        | Syscall::VfsWriteData { agent_id, .. }
        | Syscall::VfsListData { agent_id, .. }
        | Syscall::VfsStatData { agent_id, .. } => {
            (AccessLevel::User, "agent.call_tool", Some(agent_id))
        }
        Syscall::VfsNamespaceMounts { agent_id } => (
            AccessLevel::ReadOnly,
            "vfs.namespace.mounts",
            Some(agent_id),
        ),
        Syscall::VfsMountEntries { agent_id, .. } => {
            (AccessLevel::ReadOnly, "vfs.mount.entries", Some(agent_id))
        }
        Syscall::VfsMount { agent_id, .. } => (AccessLevel::Admin, "vfs.mount", Some(agent_id)),
        Syscall::VfsUnmount { agent_id, .. } => (AccessLevel::Admin, "vfs.unmount", Some(agent_id)),
        Syscall::VfsWorkspaceMounts { agent_id } => (
            AccessLevel::ReadOnly,
            "vfs.workspace.mounts",
            Some(agent_id),
        ),
        Syscall::VfsOpenWorkspace { agent_id, .. } | Syscall::VfsOpenAt { agent_id, .. } => {
            (AccessLevel::User, "vfs.workspace.open", Some(agent_id))
        }
        Syscall::VfsDupWorkspace { agent_id, .. } => {
            (AccessLevel::User, "vfs.workspace.dup", Some(agent_id))
        }
        Syscall::VfsReadWorkspace { agent_id, .. }
        | Syscall::VfsWriteWorkspace { agent_id, .. }
        | Syscall::VfsListWorkspace { agent_id, .. }
        | Syscall::VfsStatWorkspace { agent_id, .. } => {
            (AccessLevel::User, "agent.call_tool", Some(agent_id))
        }
        Syscall::GateStats => (AccessLevel::System, "system.gate_stats", None),
        Syscall::AgentInfo { agent_id } => (AccessLevel::ReadOnly, "agent.info", Some(agent_id)),
        Syscall::ListProviders => (AccessLevel::ReadOnly, "provider.list", None),
        Syscall::MemoryStore { agent_id, .. } => {
            (AccessLevel::User, "memory.store", Some(agent_id))
        }
        Syscall::MemoryQuery { agent_id, .. } => {
            (AccessLevel::ReadOnly, "memory.query", Some(agent_id))
        }
        Syscall::MemoryUpdate { agent_id, .. } => {
            (AccessLevel::User, "memory.update", Some(agent_id))
        }
        Syscall::MemoryDelete { agent_id, .. } => {
            (AccessLevel::User, "memory.delete", Some(agent_id))
        }
        Syscall::MemoryReindex { agent_id } => {
            (AccessLevel::User, "memory.reindex", Some(agent_id))
        }
        Syscall::MemoryConsolidate { agent_id, .. } => {
            (AccessLevel::User, "memory.consolidate", Some(agent_id))
        }
        Syscall::StoragePut { agent_id, .. } => (AccessLevel::User, "storage.put", Some(agent_id)),
        Syscall::StorageGet { agent_id, .. } => {
            (AccessLevel::ReadOnly, "storage.get", Some(agent_id))
        }
        Syscall::StorageList { agent_id } => {
            (AccessLevel::ReadOnly, "storage.list", Some(agent_id))
        }
        Syscall::ContextPressure { agent_id } => {
            (AccessLevel::ReadOnly, "context.pressure", Some(agent_id))
        }
        Syscall::StorageDelete { agent_id, .. } => {
            (AccessLevel::User, "storage.delete", Some(agent_id))
        }
        Syscall::SnapshotContext { agent_id, .. } => {
            (AccessLevel::User, "snapshot.create", Some(agent_id))
        }
        Syscall::RestoreSnapshot { agent_id, .. } => {
            (AccessLevel::User, "snapshot.restore", Some(agent_id))
        }
        Syscall::ListSnapshots { agent_id } => {
            (AccessLevel::ReadOnly, "snapshot.list", Some(agent_id))
        }
        Syscall::DeleteSnapshot { agent_id, .. } => {
            (AccessLevel::User, "snapshot.delete", Some(agent_id))
        }
        Syscall::Hello { .. } => (AccessLevel::ReadOnly, "protocol.hello", None),
        Syscall::DescribeProtocol => (AccessLevel::ReadOnly, "protocol.describe", None),
        Syscall::Ping => (AccessLevel::ReadOnly, "protocol.ping", None),
        Syscall::Authenticate { .. } => (AccessLevel::ReadOnly, "auth.authenticate", None),
        Syscall::LoadPackage { .. } => (AccessLevel::Admin, "package.load", None),
        Syscall::TrustPackageKey { .. } => (AccessLevel::Admin, "package.trust_key", None),
        Syscall::RevokePackageKey { .. } => (AccessLevel::Admin, "package.revoke_key", None),
        Syscall::PublishPackage { .. } => (AccessLevel::Admin, "package.publish", None),
        Syscall::YankPackage { .. } => (AccessLevel::Admin, "package.yank", None),
        Syscall::FetchPackage { .. } => (AccessLevel::ReadOnly, "package.fetch", None),
        Syscall::SearchPackages { .. } => (AccessLevel::ReadOnly, "package.search", None),
        Syscall::InstallPackage { .. } => (AccessLevel::Admin, "package.install", None),
        Syscall::RollbackPackage { .. } | Syscall::RollbackPackageExact { .. } => {
            (AccessLevel::Admin, "package.rollback", None)
        }
        Syscall::RemovePackage { .. } | Syscall::RemovePackageExact { .. } => {
            (AccessLevel::Admin, "package.remove", None)
        }
        Syscall::ListInstalledPackages => (AccessLevel::ReadOnly, "package.installed.list", None),
        Syscall::RunInstalledPackage { .. } => (AccessLevel::Admin, "package.run", None),
        Syscall::NodeInfo => (AccessLevel::System, "system.node_info", None),
        Syscall::ProveNodeIdentity { .. } => (AccessLevel::System, "cluster.identity.prove", None),
        Syscall::SetNodeAvailability { .. } => {
            (AccessLevel::System, "cluster.node.availability.set", None)
        }
        Syscall::SetNodeProfile { .. } => (AccessLevel::System, "cluster.node.profile.set", None),
        Syscall::ListNodeControlAudit { .. } => (AccessLevel::System, "cluster.node.audit", None),
        Syscall::IssueClusterJoinChallenge { .. } => {
            (AccessLevel::System, "cluster.membership.challenge", None)
        }
        Syscall::RegisterClusterMember { .. } => {
            (AccessLevel::System, "cluster.membership.join", None)
        }
        Syscall::PrepareClusterMemberCertificateRollout { .. } => {
            (AccessLevel::System, "cluster.certificate.prepare", None)
        }
        Syscall::AbortClusterMemberCertificateRollout { .. } => {
            (AccessLevel::System, "cluster.certificate.abort", None)
        }
        Syscall::FinalizeClusterMemberCertificateRollout { .. } => {
            (AccessLevel::System, "cluster.certificate.finalize", None)
        }
        Syscall::SetClusterMemberState { .. } => {
            (AccessLevel::System, "cluster.membership.state.set", None)
        }
        Syscall::GetClusterMembership => (AccessLevel::System, "cluster.membership.snapshot", None),
        Syscall::ListClusterMembershipAudit { .. } => {
            (AccessLevel::System, "cluster.membership.audit", None)
        }
        Syscall::ListClusterCertificateRolloutAudit { .. } => {
            (AccessLevel::System, "cluster.certificate.audit", None)
        }
        Syscall::ClaimClusterAgentOwnership { .. } => {
            (AccessLevel::System, "cluster.ownership.claim", None)
        }
        Syscall::RenewClusterAgentOwnership { .. } => {
            (AccessLevel::System, "cluster.ownership.renew", None)
        }
        Syscall::ReleaseClusterAgentOwnership { .. } => {
            (AccessLevel::System, "cluster.ownership.release", None)
        }
        Syscall::GetClusterAgentOwnership { .. } => {
            (AccessLevel::System, "cluster.ownership.get", None)
        }
        Syscall::ListClusterAgentOwnerships { .. } => {
            (AccessLevel::System, "cluster.ownership.list", None)
        }
        Syscall::ListClusterAgentOwnershipAudit { .. } => {
            (AccessLevel::System, "cluster.ownership.audit", None)
        }
        Syscall::InstallAgentMutationFence { .. } => (
            AccessLevel::System,
            "cluster.destination_fence.install",
            None,
        ),
        Syscall::RetireAgentMutationFence { .. } => (
            AccessLevel::System,
            "cluster.destination_fence.retire",
            None,
        ),
        Syscall::GetAgentMutationFence { .. } => {
            (AccessLevel::System, "cluster.destination_fence.get", None)
        }
        Syscall::ListAgentMutationFenceAudit { .. } => {
            (AccessLevel::System, "cluster.destination_fence.audit", None)
        }
        Syscall::FencedAgentMutation { .. } => (
            AccessLevel::System,
            "cluster.destination_fence.mutate",
            None,
        ),
        Syscall::Metrics => (AccessLevel::System, "system.metrics", None),
        Syscall::OperatorSnapshot => (AccessLevel::ReadOnly, "operator.snapshot", None),
        Syscall::ListOperatorTunables => (AccessLevel::System, "operator.tunable.list", None),
        Syscall::SetOperatorTunable { .. } => (AccessLevel::System, "operator.tunable.set", None),
        Syscall::RollbackOperatorTunable { .. } => {
            (AccessLevel::System, "operator.tunable.rollback", None)
        }
        Syscall::ListOperatorTunableAudit { .. } => {
            (AccessLevel::System, "operator.tunable.audit", None)
        }
        Syscall::CreateStorageBackup { .. } => (AccessLevel::System, "storage.backup.create", None),
        Syscall::EnforceStorageBackupRetention { .. } => {
            (AccessLevel::System, "storage.backup.retention", None)
        }
        Syscall::StorageBackupStatus => (AccessLevel::System, "storage.backup.status", None),
        Syscall::StorageDataInventory => (AccessLevel::System, "storage.data.inventory", None),
        Syscall::ListReceipts { agent_id, .. } => {
            (AccessLevel::ReadOnly, "receipt.list", Some(agent_id))
        }
        Syscall::ExportReceipt { agent_id, .. } => {
            (AccessLevel::ReadOnly, "receipt.export", Some(agent_id))
        }
        Syscall::ReceiptPublicKey => (AccessLevel::ReadOnly, "receipt.public_key", None),
        Syscall::EraseData { .. } => (AccessLevel::System, "storage.data.erase", None),
        Syscall::ListServices => (AccessLevel::System, "service.list", None),
        Syscall::StartService { .. } => (AccessLevel::System, "service.start", None),
        Syscall::StopService { .. } => (AccessLevel::System, "service.stop", None),
        Syscall::RestartService { .. } => (AccessLevel::System, "service.restart", None),
        Syscall::ReloadServices => (AccessLevel::System, "service.reload", None),
        Syscall::ListServiceHistory { .. } => (AccessLevel::System, "service.history", None),
        Syscall::ThreadStart { agent_id, .. } => {
            (AccessLevel::User, "thread.start", agent_id.as_deref())
        }
        Syscall::ThreadResume { thread_id } => {
            (AccessLevel::ReadOnly, "thread.resume", Some(thread_id))
        }
        Syscall::ThreadFork { thread_id, .. } => {
            (AccessLevel::User, "thread.fork", Some(thread_id))
        }
        Syscall::ThreadCompact { thread_id, .. } => {
            (AccessLevel::User, "thread.compact", Some(thread_id))
        }
        Syscall::ThreadList => (AccessLevel::ReadOnly, "thread.list", None),
        Syscall::TurnStart { thread_id, .. } => (AccessLevel::User, "turn.start", Some(thread_id)),
        Syscall::TurnAttach { thread_id, .. } => {
            (AccessLevel::ReadOnly, "turn.attach", Some(thread_id))
        }
        Syscall::TurnSteer { thread_id, .. } => (AccessLevel::User, "turn.steer", Some(thread_id)),
        Syscall::TurnInterrupt { thread_id, .. } => {
            (AccessLevel::User, "turn.interrupt", Some(thread_id))
        }
        Syscall::TurnStatus { thread_id } => {
            (AccessLevel::ReadOnly, "turn.status", Some(thread_id))
        }
        // The role and tenant checks here are the outer fence. Whether this
        // caller may answer this particular request (it must be the turn's
        // owner or a tenant administrator, and an administrator for an
        // administrator-level tool) is decided by
        // `conversation::authorize_answer` in the host.
        Syscall::ServerRequestAnswer { thread_id, .. } => {
            (AccessLevel::User, "turn.request.answer", Some(thread_id))
        }
        Syscall::ThreadFilesList { thread_id } => {
            (AccessLevel::ReadOnly, "thread.files.list", Some(thread_id))
        }
        Syscall::ThreadFilesRead { thread_id, .. } => {
            (AccessLevel::ReadOnly, "thread.files.read", Some(thread_id))
        }
        // Session approval rules are policy over the thread's tool calls:
        // listing and revoking them needs the right to write the thread.
        Syscall::ApprovalRulesList { thread_id } => (
            AccessLevel::User,
            "thread.approval_rules.list",
            Some(thread_id),
        ),
        Syscall::ApprovalRuleRevoke { thread_id, .. } => (
            AccessLevel::User,
            "thread.approval_rules.revoke",
            Some(thread_id),
        ),
        // As for answers, the role and tenant checks here are the outer
        // fence; `conversation::authorize_thread_access` in the host decides
        // whether this caller owns the thread (or administers its tenant).
        Syscall::ThreadCheckpointsList { thread_id } => (
            AccessLevel::User,
            "thread.checkpoints.list",
            Some(thread_id),
        ),
        Syscall::ThreadRewind { thread_id, .. } => {
            (AccessLevel::User, "thread.rewind", Some(thread_id))
        }
        Syscall::ThreadUndo { thread_id, .. } => {
            (AccessLevel::User, "thread.undo", Some(thread_id))
        }
        Syscall::ThreadDryRunTool { thread_id, .. } => {
            (AccessLevel::User, "thread.dry_run_tool", Some(thread_id))
        }
        Syscall::ThreadSkillsList { thread_id } => {
            (AccessLevel::User, "thread.skills.list", Some(thread_id))
        }
        Syscall::ThreadSkillSet { thread_id, .. } => {
            (AccessLevel::User, "thread.skills.set", Some(thread_id))
        }
    }
}

fn authorization_error() -> SyscallReply {
    SyscallReply::Error {
        message: AUTHORIZATION_DENIED.to_string(),
    }
}

fn audit_identity_mutation(
    principal: Option<&Principal>,
    action: &str,
    target_tenant: &str,
    target_id: &str,
) {
    tracing::info!(
        target: "starlings::auth_audit",
        actor_tenant = principal.map(|actor| actor.tenant_id.as_str()).unwrap_or("system"),
        actor_user = principal.map(|actor| actor.user_id.as_str()).unwrap_or("system"),
        actor_role = principal.map(|actor| actor.role.as_str()).unwrap_or("system"),
        action,
        target_tenant,
        target_id,
        "identity mutation committed"
    );
}

fn valid_identity_label(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn identity_error(message: &str) -> SyscallReply {
    SyscallReply::Error {
        message: message.into(),
    }
}

fn audit_committed_revocation(
    principal: Option<&Principal>,
    action: &str,
    tenant_id: &str,
    target_id: &str,
    result: &Result<bool, crate::KernelError>,
) {
    // A drain timeout occurs after durable revocation. Retain the committed
    // audit event even when the complete-drain receipt cannot be returned.
    if result.is_ok()
        || matches!(
            result,
            Err(crate::KernelError::CredentialRevocationIncomplete { .. })
        )
    {
        audit_identity_mutation(principal, action, tenant_id, target_id);
    }
}

fn revokes_calling_credential(call: &Syscall, principal: &Principal) -> bool {
    match call {
        Syscall::RevokeUser {
            user_id,
            confirm: true,
        } => user_id == &principal.user_id,
        Syscall::RevokeApiKey {
            key_id,
            confirm: true,
        } => principal.credential.as_ref().is_some_and(|credential| {
            credential.kind == crate::auth::CredentialKind::ApiKey && credential.id == *key_id
        }),
        _ => false,
    }
}

async fn provision_user(
    kernel: &AgentKernelImpl,
    principal: Option<&Principal>,
    tenant_id: &str,
    username: &str,
    email: &str,
    role: Role,
) -> SyscallReply {
    if !valid_identity_label(username, 256) || !valid_identity_label(email, 320) {
        return identity_error("invalid user name or email");
    }
    match kernel.register_user(tenant_id, username, email, role).await {
        Ok(id) => {
            audit_identity_mutation(principal, "auth.user.create", tenant_id, &id);
            SyscallReply::UserCreated { id }
        }
        Err(_) => identity_error("user provisioning failed: tenant unavailable or storage error"),
    }
}

async fn provision_api_key(
    kernel: &AgentKernelImpl,
    principal: Option<&Principal>,
    tenant_id: &str,
    user_id: &str,
    name: &str,
) -> SyscallReply {
    if !valid_identity_label(name, 256) {
        return identity_error("invalid API-key name");
    }
    if !kernel.user_belongs_to_tenant(user_id, tenant_id).await {
        return authorization_error();
    }
    match kernel.issue_api_key(user_id, name).await {
        Ok(key) => {
            let key_id = crate::auth::hash_secret(&key);
            audit_identity_mutation(principal, "auth.api_key.issue", tenant_id, &key_id);
            SyscallReply::ApiKeyIssued { key_id, key }
        }
        Err(_) => identity_error("API-key issuance failed: user unavailable or storage error"),
    }
}

fn audit_authorization_denial(
    kernel: &AgentKernelImpl,
    principal: &Principal,
    action: &str,
    agent_id: Option<uuid::Uuid>,
    reason: &str,
) {
    let resource = agent_id
        .map(|id| format!("agent:{id}"))
        .unwrap_or_else(|| "system".to_string());
    let credential_kind = principal
        .credential
        .as_ref()
        .map(|credential| match credential.kind {
            crate::auth::CredentialKind::ApiKey => "api_key",
            crate::auth::CredentialKind::Session => "session",
        })
        .unwrap_or("synthetic");
    let credential_id = principal
        .credential
        .as_ref()
        .map(|credential| credential.id.get(..12).unwrap_or(&credential.id))
        .unwrap_or("none");
    tracing::warn!(
        target: "starlings::authorization",
        user_id = %principal.user_id,
        tenant_id = %principal.tenant_id,
        role = principal.role.as_str(),
        credential_kind,
        credential_id,
        action,
        resource,
        reason,
        "authorization denied"
    );
    if let Some(agent_id) = agent_id {
        kernel.observability.log_action(
            agent_id,
            AgentAction {
                id: uuid::Uuid::new_v4(),
                action_type: "authorization_deny".into(),
                description: format!(
                    "Denied {action} for user {} in tenant {} ({reason})",
                    principal.user_id, principal.tenant_id
                ),
                resources_accessed: vec![resource],
                reasoning: None,
                plan_context: None,
                timestamp: chrono::Utc::now(),
            },
        );
    }
}

async fn authorize(
    kernel: &AgentKernelImpl,
    principal: Option<&Principal>,
    call: &Syscall,
) -> Result<(), SyscallReply> {
    // Open and shared-secret connections are explicit trusted-system callers.
    // Tenant credentials always take the fail-closed path below.
    let Some(principal) = principal else {
        return Ok(());
    };
    let (required, action, target) = syscall_policy(call);
    let target_id = target.and_then(|value| uuid::Uuid::parse_str(value).ok());

    if !role_allows(principal.role, required) {
        match call {
            Syscall::SetOperatorTunable { name, value, .. } => {
                kernel.operator_control.record_denial(
                    name,
                    Some(*value),
                    &format!(
                        "tenant:{} user:{} role:{}",
                        principal.tenant_id,
                        principal.user_id,
                        principal.role.as_str()
                    ),
                    "authorization denied: system scope is required",
                );
            }
            Syscall::RollbackOperatorTunable { name, .. } => {
                kernel.operator_control.record_denial(
                    name,
                    None,
                    &format!(
                        "tenant:{} user:{} role:{}",
                        principal.tenant_id,
                        principal.user_id,
                        principal.role.as_str()
                    ),
                    "authorization denied: system scope is required",
                );
            }
            _ => {}
        }
        audit_authorization_denial(kernel, principal, action, target_id, "insufficient role");
        return Err(authorization_error());
    }

    let owns_identity = match call {
        Syscall::IssueApiKey { user_id, .. } | Syscall::RevokeUser { user_id, .. } => {
            kernel
                .user_belongs_to_tenant(user_id, &principal.tenant_id)
                .await
        }
        Syscall::RevokeApiKey { key_id, .. } => {
            kernel
                .api_key_belongs_to_tenant(key_id, &principal.tenant_id)
                .await
        }
        _ => true,
    };
    if !owns_identity {
        audit_authorization_denial(
            kernel,
            principal,
            action,
            None,
            "identity is outside tenant",
        );
        return Err(authorization_error());
    }

    if let Some(target) = target {
        let Ok(agent_id) = uuid::Uuid::parse_str(target) else {
            audit_authorization_denial(kernel, principal, action, None, "invalid resource id");
            return Err(authorization_error());
        };
        let owned = matches!(
            kernel.context_manager.agent_tenant(agent_id),
            Ok(Some(ref tenant_id)) if tenant_id == &principal.tenant_id
        );
        if !owned {
            audit_authorization_denial(
                kernel,
                principal,
                action,
                Some(agent_id),
                "resource is absent or belongs to another tenant",
            );
            return Err(authorization_error());
        }
    }

    // Inside the tenant, a thread belongs to the user who started it. This
    // is the one place the rule is enforced for every surface: conversation
    // operations on an existing thread or turn, and every agent operation
    // on a thread's agent, are refused here before they reach the host.
    if let Some((agent, access)) = thread_target(call, required, target) {
        if let Some(host) = kernel.conversation_host() {
            let allowed = uuid::Uuid::parse_str(agent)
                .ok()
                .and_then(|agent| host.thread_owner(agent).ok())
                .is_some_and(|ownership| {
                    ownership
                        .authorize(&conversation_caller(Some(principal)), access)
                        .is_ok()
                });
            if !allowed {
                audit_authorization_denial(
                    kernel,
                    principal,
                    action,
                    target_id,
                    "the thread belongs to another user",
                );
                return Err(authorization_error());
            }
        }
    }

    Ok(())
}

/// The agent whose thread `call` reaches and what it does to the thread,
/// for the ownership fence in [`authorize`]. `None` for an operation that
/// reaches no existing thread: starting a thread on a new agent, listing
/// threads (filtered in [`dispatch_conversation`]) and answering a server
/// request, which `conversation::authorize_answer` alone decides.
fn thread_target<'a>(
    call: &'a Syscall,
    required: AccessLevel,
    target: Option<&'a str>,
) -> Option<(&'a str, crate::conversation::ThreadAccess)> {
    use crate::conversation::ThreadAccess::{Change, Read};
    let change_unless = |preview: bool| if preview { Read } else { Change };
    match call {
        Syscall::ThreadStart { agent_id, .. } => agent_id.as_deref().map(|agent| (agent, Read)),
        Syscall::ThreadList | Syscall::ServerRequestAnswer { .. } => None,
        Syscall::ThreadResume { thread_id }
        | Syscall::ThreadFork { thread_id, .. }
        | Syscall::TurnAttach { thread_id, .. }
        | Syscall::TurnStatus { thread_id }
        | Syscall::ThreadFilesList { thread_id }
        | Syscall::ThreadFilesRead { thread_id, .. }
        | Syscall::ThreadCheckpointsList { thread_id }
        | Syscall::ThreadDryRunTool { thread_id, .. }
        | Syscall::ThreadSkillsList { thread_id } => Some((thread_id, Read)),
        Syscall::ThreadCompact { thread_id, .. }
        | Syscall::TurnStart { thread_id, .. }
        | Syscall::TurnSteer { thread_id, .. }
        | Syscall::TurnInterrupt { thread_id, .. }
        | Syscall::ThreadSkillSet { thread_id, .. } => Some((thread_id, Change)),
        // Session approval rules are policy over the thread's tool calls:
        // listing them is as privileged as revoking them.
        Syscall::ApprovalRulesList { thread_id }
        | Syscall::ApprovalRuleRevoke { thread_id, .. } => Some((thread_id, Change)),
        Syscall::ThreadRewind {
            thread_id, preview, ..
        }
        | Syscall::ThreadUndo {
            thread_id, preview, ..
        } => Some((thread_id, change_unless(*preview))),
        _ => target.map(|agent| {
            (
                agent,
                if required == AccessLevel::ReadOnly {
                    Read
                } else {
                    Change
                },
            )
        }),
    }
}

async fn dispatch_lifecycle<F, Fut>(agent_id: String, action: F) -> SyscallReply
where
    F: FnOnce(uuid::Uuid) -> Fut,
    Fut: std::future::Future<Output = Result<crate::AgentState, crate::KernelError>>,
{
    let id = match uuid::Uuid::parse_str(&agent_id) {
        Ok(id) => id,
        Err(_) => {
            return SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            }
        }
    };
    match action(id).await {
        Ok(state) => SyscallReply::AgentStatus {
            state: format!("{state:?}"),
            checkpoint_id: None,
            resumed_content: None,
            resumed_tool_calls: None,
            resumed_tokens: None,
        },
        Err(error) => SyscallReply::Error {
            message: error.to_string(),
        },
    }
}

fn enforce_node_admission(kernel: &AgentKernelImpl, call: &Syscall) -> Result<(), String> {
    use crate::cluster_control::NodeAvailability;

    let availability = kernel
        .cluster_control
        .status()
        .map_err(|error| format!("node control unavailable: {error}"))?
        .availability;
    match availability {
        NodeAvailability::Active => Ok(()),
        NodeAvailability::Draining if starts_new_work(call) => {
            Err("node unavailable: draining rejects new workload admission".to_string())
        }
        NodeAvailability::Draining => Ok(()),
        NodeAvailability::Quarantined if quarantine_recovery_call(call) => Ok(()),
        NodeAvailability::Quarantined => {
            Err("node unavailable: quarantined by operator".to_string())
        }
    }
}

fn starts_new_work(call: &Syscall) -> bool {
    if let Syscall::FencedAgentMutation { mutation, .. } = call {
        return starts_new_work(mutation);
    }
    matches!(
        call,
        Syscall::CreateAgent { .. }
            | Syscall::CloneAgent { .. }
            | Syscall::ResumeAgent { .. }
            | Syscall::ResumeGenerationCheckpoint { .. }
            | Syscall::SendMessage { .. }
            | Syscall::SendMessageStream { .. }
            | Syscall::ThreadStart { .. }
            | Syscall::ThreadFork { .. }
            | Syscall::ThreadCompact { .. }
            | Syscall::TurnStart { .. }
            | Syscall::CallTool { .. }
            | Syscall::VfsOpen { .. }
            | Syscall::VfsInvoke { .. }
            | Syscall::VfsOpenWorkspace { .. }
            | Syscall::VfsOpenAt { .. }
            | Syscall::VfsDupWorkspace { .. }
            | Syscall::VfsReadWorkspace { .. }
            | Syscall::VfsWriteWorkspace { .. }
            | Syscall::VfsListWorkspace { .. }
            | Syscall::VfsStatWorkspace { .. }
            | Syscall::VfsMount { .. }
            | Syscall::VfsOpenData { .. }
            | Syscall::VfsDupData { .. }
            | Syscall::VfsReadData { .. }
            | Syscall::VfsWriteData { .. }
            | Syscall::VfsListData { .. }
            | Syscall::VfsStatData { .. }
            | Syscall::RunInstalledPackage { .. }
    )
}

fn mutable_agent_target(call: &Syscall) -> Option<&str> {
    match call {
        Syscall::PauseAgent { agent_id }
        | Syscall::CloneAgent { agent_id, .. }
        | Syscall::ResumeAgent { agent_id }
        | Syscall::StopAgent { agent_id }
        | Syscall::KillAgent { agent_id }
        | Syscall::ResumeGenerationCheckpoint { agent_id, .. }
        | Syscall::DeleteGenerationCheckpoint { agent_id, .. }
        | Syscall::SendMessage { agent_id, .. }
        | Syscall::SendMessageStream { agent_id, .. }
        | Syscall::CancelRequest { agent_id, .. }
        | Syscall::CallTool { agent_id, .. }
        | Syscall::VfsOpen { agent_id, .. }
        | Syscall::VfsInvoke { agent_id, .. }
        | Syscall::VfsClose { agent_id, .. }
        | Syscall::VfsOpenWorkspace { agent_id, .. }
        | Syscall::VfsOpenAt { agent_id, .. }
        | Syscall::VfsDupWorkspace { agent_id, .. }
        | Syscall::VfsReadWorkspace { agent_id, .. }
        | Syscall::VfsWriteWorkspace { agent_id, .. }
        | Syscall::VfsListWorkspace { agent_id, .. }
        | Syscall::VfsStatWorkspace { agent_id, .. }
        | Syscall::VfsMount { agent_id, .. }
        | Syscall::VfsUnmount { agent_id, .. }
        | Syscall::VfsOpenData { agent_id, .. }
        | Syscall::VfsDupData { agent_id, .. }
        | Syscall::VfsReadData { agent_id, .. }
        | Syscall::VfsWriteData { agent_id, .. }
        | Syscall::VfsListData { agent_id, .. }
        | Syscall::VfsStatData { agent_id, .. }
        | Syscall::MemoryStore { agent_id, .. }
        | Syscall::MemoryUpdate { agent_id, .. }
        | Syscall::MemoryDelete { agent_id, .. }
        | Syscall::MemoryReindex { agent_id }
        | Syscall::MemoryConsolidate { agent_id, .. }
        | Syscall::StoragePut { agent_id, .. }
        | Syscall::StorageDelete { agent_id, .. }
        | Syscall::SnapshotContext { agent_id, .. }
        | Syscall::RestoreSnapshot { agent_id, .. }
        | Syscall::DeleteSnapshot { agent_id, .. } => Some(agent_id),
        Syscall::ThreadStart {
            agent_id: Some(agent_id),
            ..
        } => Some(agent_id),
        Syscall::ThreadFork { thread_id, .. }
        | Syscall::ThreadCompact { thread_id, .. }
        | Syscall::TurnStart { thread_id, .. }
        | Syscall::TurnSteer { thread_id, .. }
        | Syscall::TurnInterrupt { thread_id, .. }
        | Syscall::ServerRequestAnswer { thread_id, .. }
        | Syscall::ApprovalRulesList { thread_id }
        | Syscall::ApprovalRuleRevoke { thread_id, .. }
        | Syscall::ThreadCheckpointsList { thread_id }
        | Syscall::ThreadRewind { thread_id, .. }
        | Syscall::ThreadUndo { thread_id, .. }
        | Syscall::ThreadDryRunTool { thread_id, .. }
        | Syscall::ThreadSkillsList { thread_id }
        | Syscall::ThreadSkillSet { thread_id, .. } => Some(thread_id),
        _ => None,
    }
}

/// Conversation operations are served by the user-space host under the
/// caller's own identity. They are never accepted inside a fenced envelope,
/// whose nested operation runs as the trusted system caller.
fn is_conversation_call(call: &Syscall) -> bool {
    matches!(
        call,
        Syscall::ThreadStart { .. }
            | Syscall::ThreadResume { .. }
            | Syscall::ThreadFork { .. }
            | Syscall::ThreadCompact { .. }
            | Syscall::ThreadList
            | Syscall::TurnStart { .. }
            | Syscall::TurnAttach { .. }
            | Syscall::TurnSteer { .. }
            | Syscall::TurnInterrupt { .. }
            | Syscall::TurnStatus { .. }
            | Syscall::ServerRequestAnswer { .. }
            | Syscall::ThreadFilesList { .. }
            | Syscall::ThreadFilesRead { .. }
            | Syscall::ThreadCheckpointsList { .. }
            | Syscall::ThreadRewind { .. }
            | Syscall::ThreadUndo { .. }
            | Syscall::ThreadDryRunTool { .. }
            | Syscall::ThreadSkillsList { .. }
            | Syscall::ThreadSkillSet { .. }
    )
}

fn enforce_unfenced_agent_mutation(kernel: &AgentKernelImpl, agent_id: &str) -> Result<(), String> {
    match kernel.cluster_control.agent_mutation_fence(agent_id) {
        Ok(Some(_)) => Err("agent mutation requires an exact destination ownership fence".into()),
        Ok(None) => Ok(()),
        Err(error) => Err(format!(
            "agent mutation fence verification unavailable: {error}"
        )),
    }
}

fn mutation_fence_barrier_for(
    kernel: &AgentKernelImpl,
    agent_id: &str,
) -> Result<(crate::AgentId, std::sync::Arc<tokio::sync::RwLock<()>>), String> {
    let parsed =
        uuid::Uuid::parse_str(agent_id).map_err(|_| format!("invalid agent id: {agent_id}"))?;
    Ok((parsed, kernel.agent_mutation_fence_barrier(parsed)))
}

fn quarantine_recovery_call(call: &Syscall) -> bool {
    if let Syscall::FencedAgentMutation { mutation, .. } = call {
        return quarantine_recovery_call(mutation);
    }
    matches!(
        call,
        Syscall::Hello { .. }
            | Syscall::DescribeProtocol
            | Syscall::Ping
            | Syscall::Authenticate { .. }
            | Syscall::NodeInfo
            | Syscall::ProveNodeIdentity { .. }
            | Syscall::SetNodeAvailability { .. }
            | Syscall::SetNodeProfile { .. }
            | Syscall::ListNodeControlAudit { .. }
            | Syscall::IssueClusterJoinChallenge { .. }
            | Syscall::RegisterClusterMember { .. }
            | Syscall::PrepareClusterMemberCertificateRollout { .. }
            | Syscall::AbortClusterMemberCertificateRollout { .. }
            | Syscall::FinalizeClusterMemberCertificateRollout { .. }
            | Syscall::SetClusterMemberState { .. }
            | Syscall::GetClusterMembership
            | Syscall::ListClusterMembershipAudit { .. }
            | Syscall::ListClusterCertificateRolloutAudit { .. }
            | Syscall::ClaimClusterAgentOwnership { .. }
            | Syscall::RenewClusterAgentOwnership { .. }
            | Syscall::ReleaseClusterAgentOwnership { .. }
            | Syscall::GetClusterAgentOwnership { .. }
            | Syscall::ListClusterAgentOwnerships { .. }
            | Syscall::ListClusterAgentOwnershipAudit { .. }
            | Syscall::InstallAgentMutationFence { .. }
            | Syscall::RetireAgentMutationFence { .. }
            | Syscall::GetAgentMutationFence { .. }
            | Syscall::ListAgentMutationFenceAudit { .. }
            | Syscall::Metrics
            | Syscall::OperatorSnapshot
            | Syscall::ListOperatorTunables
            | Syscall::ListOperatorTunableAudit { .. }
            | Syscall::CreateStorageBackup { .. }
            | Syscall::EnforceStorageBackupRetention { .. }
            | Syscall::StorageBackupStatus
            | Syscall::StorageDataInventory
            | Syscall::EraseData { .. }
            | Syscall::ListServices
            | Syscall::ListServiceHistory { .. }
            | Syscall::ListAgents
            | Syscall::GetAgentStatus { .. }
            | Syscall::WaitAgent { .. }
            | Syscall::ListGenerationCheckpoints { .. }
            | Syscall::AgentInfo { .. }
            | Syscall::PauseAgent { .. }
            | Syscall::StopAgent { .. }
            | Syscall::KillAgent { .. }
            | Syscall::CancelRequest { .. }
    )
}

fn default_workspace_read_bytes() -> u32 {
    64 * 1024
}

fn workspace_error(error: crate::vfs::workspace::WorkspaceError) -> SyscallReply {
    use crate::vfs::workspace::WorkspaceError;
    match error {
        WorkspaceError::Vfs(error) => vfs_error(error),
        WorkspaceError::Invalid(message) => SyscallReply::TypedError {
            code: WireErrorCode::InvalidArgument,
            message,
            retryable: false,
        },
        WorkspaceError::PermissionDenied => SyscallReply::TypedError {
            code: WireErrorCode::PermissionDenied,
            message: "workspace handle rights denied".into(),
            retryable: false,
        },
        WorkspaceError::Tool(crate::tools::ToolAuthorizationError::InvalidDeclaration(message))
            if message == "VFS tool binding revoked"
                || message == crate::tools::TOOL_NOT_FOUND_ERROR =>
        {
            vfs_error(crate::vfs::VfsError::NotFound)
        }
        WorkspaceError::Tool(error) => SyscallReply::Error {
            message: format!("workspace tool denied by kernel: {error}"),
        },
        WorkspaceError::Backing(message)
            if message.to_ascii_lowercase().contains("quota exceeded") =>
        {
            SyscallReply::TypedError {
                code: WireErrorCode::QuotaExceeded,
                message,
                retryable: false,
            }
        }
        WorkspaceError::Backing(message) => SyscallReply::Error { message },
    }
}

fn empty_data_args() -> serde_json::Value {
    serde_json::json!({})
}
fn data_error(error: crate::vfs::data::DataError) -> SyscallReply {
    use crate::vfs::data::DataError;
    match error {
        DataError::Vfs(error) => vfs_error(error),
        DataError::Invalid(message) => SyscallReply::TypedError {
            code: WireErrorCode::InvalidArgument,
            message,
            retryable: false,
        },
        DataError::PermissionDenied => SyscallReply::TypedError {
            code: WireErrorCode::PermissionDenied,
            message: "data VFS rights denied".into(),
            retryable: false,
        },
        DataError::Backing(message) if message.contains("context storage pressure") => {
            SyscallReply::TypedError {
                code: WireErrorCode::QuotaExceeded,
                message,
                retryable: false,
            }
        }
        error => SyscallReply::Error {
            message: error.to_string(),
        },
    }
}
async fn dispatch_data_call(
    kernel: &AgentKernelImpl,
    agent: &str,
    handle: &str,
    right: crate::vfs::workspace::WorkspaceRight,
    args: serde_json::Value,
) -> SyscallReply {
    match uuid::Uuid::parse_str(agent) {
        Ok(agent) => match kernel.vfs_data_call(agent, handle, right, args).await {
            Ok(data) => SyscallReply::ToolResult { data },
            Err(error) => data_error(error),
        },
        Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
    }
}

fn vfs_error(error: crate::vfs::VfsError) -> SyscallReply {
    let code = match error {
        crate::vfs::VfsError::InvalidPath => WireErrorCode::InvalidArgument,
        crate::vfs::VfsError::NotFound => WireErrorCode::NotFound,
        crate::vfs::VfsError::Capacity => WireErrorCode::QuotaExceeded,
        crate::vfs::VfsError::Unavailable => WireErrorCode::Unavailable,
        crate::vfs::VfsError::MountConflict => WireErrorCode::Conflict,
    };
    SyscallReply::TypedError {
        code,
        message: error.to_string(),
        retryable: false,
    }
}

async fn dispatch_tool_call(
    kernel: &AgentKernelImpl,
    agent_id: &str,
    tool: &str,
    args: &serde_json::Value,
    lease: Option<std::sync::Arc<crate::vfs::ToolHandleLease>>,
) -> SyscallReply {
    let id = match uuid::Uuid::parse_str(agent_id) {
        Ok(id) => id,
        Err(_) => {
            return SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            }
        }
    };
    if lease
        .as_ref()
        .is_some_and(|lease| !kernel.vfs_lease_live(id, lease))
    {
        return vfs_error(crate::vfs::VfsError::NotFound);
    }
    // Security preparation is shared with executor/MCP/SDK so action,
    // resource extraction, and accounting cannot drift by entry point.
    let (prepared_tool, _tool_slot) = match kernel
        .tool_registry
        .authorize_and_acquire_bound_call(
            &kernel.syscall_gate,
            id,
            tool,
            args,
            lease.as_ref().map(|lease| lease.binding_id),
        )
        .await
    {
        Ok((prepared, slot)) => (prepared, slot),
        Err(crate::tools::ToolAuthorizationError::InvalidDeclaration(error))
            if error == "VFS tool binding revoked" =>
        {
            return vfs_error(crate::vfs::VfsError::NotFound);
        }
        Err(crate::tools::ToolAuthorizationError::InvalidDeclaration(error))
            if error == crate::tools::TOOL_NOT_FOUND_ERROR =>
        {
            return SyscallReply::Error { message: error }
        }
        Err(error) => {
            return SyscallReply::Error {
                message: format!("tool '{tool}' denied by kernel: {error}"),
            }
        }
    };

    if lease.as_ref().is_some_and(|lease| {
        !kernel.vfs_lease_live(id, lease)
            || kernel
                .tool_registry
                .binding_id_for_agent(&kernel.syscall_gate, id, tool)
                != Some(lease.binding_id)
    }) {
        return vfs_error(crate::vfs::VfsError::NotFound);
    }
    let reply = match kernel.resource_broker.execute(prepared_tool.request).await {
        Ok(resp) if resp.success => SyscallReply::ToolResult { data: resp.data },
        Ok(resp) => SyscallReply::Error {
            message: format!("tool '{tool}' failed: {}", resp.error.unwrap_or_default()),
        },
        Err(e) => SyscallReply::Error {
            message: format!("tool '{tool}' error: {e}"),
        },
    };
    reply
}

/// Dispatch a single syscall against the kernel. Pure routing — every call goes
/// through the same `AgentKernelImpl` methods the in-process paths use, so the
/// syscall gate's capability/MAC/approval/cgroup/namespace checks still apply.
///
/// Tenant-agnostic entry point (no bound tenant): equivalent to
/// [`dispatch_scoped`] with `None`. Used by the MCP server and any caller that
/// doesn't carry a tenant context.
pub async fn dispatch(kernel: &AgentKernelImpl, call: Syscall) -> SyscallReply {
    dispatch_scoped(kernel, call, None).await
}

/// Dispatch a syscall on behalf of an optional authenticated principal. A
/// tenant principal is centrally authorized before operation-specific routing;
/// trusted open/shared-secret connections use `None` as the system caller.
pub async fn dispatch_scoped(
    kernel: &AgentKernelImpl,
    call: Syscall,
    principal: Option<&Principal>,
) -> SyscallReply {
    let (_, action, _) = syscall_policy(&call);
    let subsystem = crate::telemetry::RequestSubsystem::from_action(action);
    let correlation_id = uuid::Uuid::new_v4();
    let tenant_scoped = principal.is_some();
    let mut observation = kernel.request_telemetry.start(subsystem);
    let started = std::time::Instant::now();
    let span = tracing::info_span!(
        target: "starlings::request",
        "starlings.request",
        correlation_id = %correlation_id,
        action,
        subsystem = subsystem.as_str(),
        tenant_scoped
    );

    async {
        let kernel_span = tracing::info_span!(
            target: "starlings::request",
            "kernel.dispatch",
            component = "kernel"
        );
        let reply = async {
            let component = trace_component(action);
            let component_span = tracing::info_span!(
                target: "starlings::request",
                "kernel.component",
                component
            );
            dispatch_scoped_inner_with_fence(kernel, call, principal, false, false)
                .instrument(component_span)
                .await
        }
        .instrument(kernel_span)
        .await;
        let outcome = request_outcome(&reply);
        observation.finish(outcome);
        tracing::info!(
            target: "starlings::request",
            outcome = outcome.as_str(),
            duration_ms = started.elapsed().as_secs_f64() * 1_000.0,
            "request completed"
        );
        reply
    }
    .instrument(span)
    .await
}

fn trace_component(action: &str) -> &'static str {
    if matches!(action, "agent.send_message" | "agent.send_message_stream") {
        "provider"
    } else if action == "agent.call_tool" {
        "tool"
    } else if matches!(
        action.split_once('.').map_or(action, |(prefix, _)| prefix),
        "checkpoint" | "context" | "memory" | "snapshot" | "storage"
    ) {
        "persistence"
    } else {
        "kernel"
    }
}

fn request_outcome(reply: &SyscallReply) -> crate::telemetry::RequestOutcome {
    let code = match reply {
        SyscallReply::Error { message } => Some(WireErrorCode::classify(message).0),
        SyscallReply::TypedError { code, .. } | SyscallReply::StreamFailed { code, .. } => {
            Some(*code)
        }
        _ => None,
    };
    match code {
        None => crate::telemetry::RequestOutcome::Success,
        Some(WireErrorCode::Timeout) => crate::telemetry::RequestOutcome::TimedOut,
        Some(WireErrorCode::Cancelled) => crate::telemetry::RequestOutcome::Cancelled,
        Some(WireErrorCode::Unavailable | WireErrorCode::Provider | WireErrorCode::Internal) => {
            crate::telemetry::RequestOutcome::Failed
        }
        Some(_) => crate::telemetry::RequestOutcome::Rejected,
    }
}

fn configured_cluster_authority(
    kernel: &AgentKernelImpl,
) -> std::io::Result<Option<ClusterAuthorityHandle>> {
    kernel.cluster_authority().map_err(std::io::Error::other)
}

fn authority_operation_id(operation_id: Option<String>) -> String {
    operation_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
}

fn local_authority_actor(kernel: &AgentKernelImpl) -> String {
    authority_system_actor(&kernel.cluster_control.identity().node_id)
}

async fn commit_delegated_authority(
    kernel: &AgentKernelImpl,
    authority: &ClusterAuthorityHandle,
    command: AuthorityCommand,
) -> std::io::Result<AuthorityResponse> {
    let identity = kernel.cluster_control.identity();
    let delegation = sign_authority_delegation(&command, &identity.node_id, |payload| {
        kernel
            .cluster_control
            .sign_challenge(payload)
            .map_err(std::io::Error::other)
    })?;
    authority.commit(command, delegation).await
}

#[allow(clippy::too_many_arguments)]
async fn verify_quorum_destination_authority(
    authority: &ClusterAuthorityHandle,
    agent_id: &str,
    cluster_id: &str,
    owner_node_id: &str,
    authority_term: u64,
    authority_generation: u64,
    fencing_token: u64,
    proof_expires_at: DateTime<Utc>,
) -> std::io::Result<()> {
    let view = authority.linearizable_view().await?;
    verify_quorum_destination_authority_view(
        &view,
        agent_id,
        cluster_id,
        owner_node_id,
        authority_term,
        authority_generation,
        fencing_token,
        proof_expires_at,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_quorum_destination_authority_view(
    view: &crate::cluster_consensus::ReplicatedAuthorityView,
    agent_id: &str,
    cluster_id: &str,
    owner_node_id: &str,
    authority_term: u64,
    authority_generation: u64,
    fencing_token: u64,
    proof_expires_at: DateTime<Utc>,
) -> std::io::Result<()> {
    let ownership = view
        .ownerships
        .iter()
        .find(|ownership| ownership.agent_id == agent_id)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "destination authority rejected an unknown ownership record",
            )
        })?;
    if view.membership.cluster_id != cluster_id
        || ownership.owner_node_id != owner_node_id
        || ownership.authority_term != authority_term
        || ownership.generation != authority_generation
        || ownership.fencing_token != fencing_token
        || ownership.lease_expires_at != proof_expires_at
        || ownership.state != crate::cluster_control::ClusterOwnershipState::Active
        || view.logical_time >= proof_expires_at
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "destination authority rejected ownership evidence that is not the exact active quorum revision",
        ));
    }
    Ok(())
}

fn authority_command_error(response: AuthorityResponse) -> SyscallReply {
    match response {
        AuthorityResponse::Rejected {
            reason, message, ..
        } => {
            let category = match reason {
                AuthorityRejection::InvalidOperationId | AuthorityRejection::InvalidCommand => {
                    "invalid replicated authority command"
                }
                AuthorityRejection::OperationIdConflict
                | AuthorityRejection::SequenceMismatch
                | AuthorityRejection::Conflict => "replicated authority conflict",
                AuthorityRejection::ReceiptCapacityReached
                | AuthorityRejection::SequenceExhausted
                | AuthorityRejection::NotInitialized
                | AuthorityRejection::CapacityReached => "replicated authority unavailable",
            };
            SyscallReply::Error {
                message: format!("{category}: {message}"),
            }
        }
        other => SyscallReply::Error {
            message: format!("replicated authority returned an unexpected response: {other:?}"),
        },
    }
}

fn authority_io_error(error: std::io::Error) -> SyscallReply {
    let category = match error.kind() {
        std::io::ErrorKind::InvalidData
        | std::io::ErrorKind::InvalidInput
        | std::io::ErrorKind::Other => "replicated authority internal",
        _ => "replicated authority unavailable",
    };
    SyscallReply::Error {
        message: format!("{category}: {error}"),
    }
}

async fn dispatch_scoped_inner_with_fence(
    kernel: &AgentKernelImpl,
    call: Syscall,
    principal: Option<&Principal>,
    fence_verified: bool,
    erasure_read_inherited: bool,
) -> SyscallReply {
    // A fenced envelope recursively dispatches while its outer erasure read
    // guard remains alive. Do not reacquire this writer-preferring lock in the
    // same task: a queued erasure writer would otherwise deadlock between the
    // inherited and recursive read acquisitions.
    let _erasure_read = if erasure_read_inherited || matches!(&call, Syscall::EraseData { .. }) {
        None
    } else {
        Some(kernel.erasure_barrier.read().await)
    };
    if let Err(reply) = authorize(kernel, principal, &call).await {
        return reply;
    }
    if let Err(message) = enforce_node_admission(kernel, &call) {
        return SyscallReply::Error { message };
    }
    if let Syscall::FencedAgentMutation {
        agent_id,
        proof,
        mutation,
    } = call
    {
        if is_conversation_call(&mutation) {
            return SyscallReply::Error {
                message: "conversation operations are not accepted inside a fenced envelope".into(),
            };
        }
        let Some(target) = mutable_agent_target(&mutation) else {
            return SyscallReply::Error {
                message: "destination fence rejected a non-agent or read-only operation".into(),
            };
        };
        let (parsed_agent, barrier) = match mutation_fence_barrier_for(kernel, &agent_id) {
            Ok(result) => result,
            Err(message) => return SyscallReply::Error { message },
        };
        let parsed_target = match uuid::Uuid::parse_str(target) {
            Ok(parsed) => parsed,
            Err(_) => {
                return SyscallReply::Error {
                    message: format!("invalid agent id: {target}"),
                }
            }
        };
        if parsed_target != parsed_agent {
            return SyscallReply::Error {
                message: "destination fence agent does not match the nested mutation target".into(),
            };
        }
        let canonical_agent_id = parsed_agent.to_string();
        // A fenced cancellation is bound to the proof captured by the active
        // stream registration. It deliberately does not queue for this
        // writer-preferring barrier: a pending handoff writer must not prevent
        // the old owner from cancelling the stream that writer is draining.
        // Proof-matching on the active request prevents a verified old cancel
        // from signalling a later stream that reused the request id.
        if let Syscall::CancelRequest { request_id, .. } = mutation.as_ref() {
            if let Err(error) = kernel.cluster_control.verify_agent_mutation_fence(
                &canonical_agent_id,
                &proof.cluster_id,
                &proof.owner_node_id,
                proof.authority_term,
                proof.authority_generation,
                proof.fencing_token,
                proof.proof_expires_at,
            ) {
                return SyscallReply::Error {
                    message: error.to_string(),
                };
            }
            let request_fence = crate::ActiveRequestFence {
                cluster_id: proof.cluster_id,
                owner_node_id: proof.owner_node_id,
                authority_term: proof.authority_term,
                authority_generation: proof.authority_generation,
                fencing_token: proof.fencing_token,
                proof_expires_at: proof.proof_expires_at,
            };
            return SyscallReply::RequestCancellation {
                request_id: request_id.clone(),
                accepted: kernel.cancel_request_fenced(parsed_agent, request_id, &request_fence),
            };
        }
        // Hold the shared guard through verification and the complete nested
        // operation. Install/retire takes the matching exclusive guard.
        let _mutation_fence_read = barrier.read().await;
        if let Err(error) = kernel.cluster_control.verify_agent_mutation_fence(
            &canonical_agent_id,
            &proof.cluster_id,
            &proof.owner_node_id,
            proof.authority_term,
            proof.authority_generation,
            proof.fencing_token,
            proof.proof_expires_at,
        ) {
            return SyscallReply::Error {
                message: error.to_string(),
            };
        }
        return Box::pin(dispatch_scoped_inner_with_fence(
            kernel, *mutation, None, true, true,
        ))
        .await;
    }
    let _mutation_fence_read = if !fence_verified {
        if let Some(agent_id) = mutable_agent_target(&call) {
            let (parsed_agent, barrier) = match mutation_fence_barrier_for(kernel, agent_id) {
                Ok(result) => result,
                Err(message) => return SyscallReply::Error { message },
            };
            let guard = barrier.read_owned().await;
            if let Err(message) = enforce_unfenced_agent_mutation(kernel, &parsed_agent.to_string())
            {
                return SyscallReply::Error { message };
            }
            Some(guard)
        } else {
            None
        }
    } else {
        None
    };
    let tenant = principal.map(|principal| principal.tenant_id.as_str());
    let package_scope = tenant.unwrap_or(crate::context::DEFAULT_TENANT);
    let package_actor = principal
        .map(|principal| principal.user_id.as_str())
        .unwrap_or("system");
    match call {
        Syscall::CreateTenant { name } => {
            if !valid_identity_label(&name, 256) {
                return identity_error("invalid tenant name");
            }
            match kernel.create_tenant(&name).await {
                Ok(id) => {
                    audit_identity_mutation(principal, "auth.tenant.create", &id, &id);
                    SyscallReply::TenantCreated { id }
                }
                Err(_) => identity_error("tenant provisioning failed: storage error"),
            }
        }
        Syscall::ListTenants => SyscallReply::Tenants {
            tenants: kernel.list_tenants().await,
        },
        Syscall::RevokeTenant { tenant_id, confirm } => {
            if uuid::Uuid::parse_str(&tenant_id).is_err() {
                return identity_error("invalid tenant identifier");
            }
            if !confirm {
                return identity_error("tenant revocation requires confirmation");
            }
            let result = kernel.revoke_tenant(&tenant_id).await;
            audit_committed_revocation(
                principal,
                "auth.tenant.revoke",
                &tenant_id,
                &tenant_id,
                &result,
            );
            match result {
                Ok(existed) => SyscallReply::TenantRevoked { existed },
                Err(error) => identity_error(&error.to_string()),
            }
        }
        Syscall::CreateUser {
            username,
            email,
            role,
        } => {
            let Some(tenant) = tenant else {
                return identity_error(
                    "trusted-system user creation requires explicit tenant selection",
                );
            };
            provision_user(kernel, principal, tenant, &username, &email, role).await
        }
        Syscall::CreateUserForTenant {
            tenant_id,
            username,
            email,
            role,
        } => provision_user(kernel, principal, &tenant_id, &username, &email, role).await,
        Syscall::ListUsers => {
            let Some(tenant) = tenant else {
                return identity_error(
                    "trusted-system user listing requires explicit tenant selection",
                );
            };
            SyscallReply::Users {
                users: kernel.list_users(tenant).await,
            }
        }
        Syscall::ListUsersForTenant { tenant_id } => SyscallReply::Users {
            users: kernel.list_users(&tenant_id).await,
        },
        Syscall::RevokeUser { user_id, confirm } => {
            if uuid::Uuid::parse_str(&user_id).is_err() {
                return identity_error("invalid user identifier");
            }
            if !confirm {
                return identity_error("user revocation requires confirmation");
            }
            let target_tenant = tenant.unwrap_or("system");
            let result = kernel.revoke_user(&user_id).await;
            audit_committed_revocation(
                principal,
                "auth.user.revoke",
                target_tenant,
                &user_id,
                &result,
            );
            match result {
                Ok(existed) => SyscallReply::UserRevoked { existed },
                Err(error) => identity_error(&error.to_string()),
            }
        }
        Syscall::IssueApiKey { user_id, name } => {
            let Some(tenant) = tenant else {
                return identity_error(
                    "trusted-system key issuance requires explicit tenant selection",
                );
            };
            provision_api_key(kernel, principal, tenant, &user_id, &name).await
        }
        Syscall::IssueApiKeyForTenant {
            tenant_id,
            user_id,
            name,
        } => provision_api_key(kernel, principal, &tenant_id, &user_id, &name).await,
        Syscall::ListApiKeys => {
            let Some(tenant) = tenant else {
                return identity_error(
                    "trusted-system key listing requires explicit tenant selection",
                );
            };
            SyscallReply::ApiKeys {
                keys: kernel.list_api_keys(tenant).await,
            }
        }
        Syscall::ListApiKeysForTenant { tenant_id } => SyscallReply::ApiKeys {
            keys: kernel.list_api_keys(&tenant_id).await,
        },
        Syscall::RevokeApiKey { key_id, confirm } => {
            if !confirm {
                return identity_error("API-key revocation requires confirmation");
            }
            let result = kernel.revoke_api_key_id(&key_id).await;
            audit_committed_revocation(
                principal,
                "auth.api_key.revoke",
                tenant.unwrap_or("system"),
                &key_id,
                &result,
            );
            match result {
                Ok(existed) => SyscallReply::ApiKeyRevoked { existed },
                Err(error) => identity_error(&error.to_string()),
            }
        }
        Syscall::CreateAgent {
            agent_id,
            ownership_proof,
            name,
            task,
            provider,
            profile,
            priority,
        } => {
            let (requested_agent_id, _reservation_guard) = match (agent_id, ownership_proof) {
                (Some(agent_id), Some(proof)) => {
                    let (parsed_agent, barrier) =
                        match mutation_fence_barrier_for(kernel, &agent_id) {
                            Ok(result) => result,
                            Err(message) => return SyscallReply::Error { message },
                        };
                    let guard = barrier.read_owned().await;
                    if let Err(error) = kernel.cluster_control.verify_agent_mutation_fence(
                        &parsed_agent.to_string(),
                        &proof.cluster_id,
                        &proof.owner_node_id,
                        proof.authority_term,
                        proof.authority_generation,
                        proof.fencing_token,
                        proof.proof_expires_at,
                    ) {
                        return SyscallReply::Error {
                            message: error.to_string(),
                        };
                    }
                    (Some(parsed_agent), Some(guard))
                }
                (Some(_), None) => {
                    return SyscallReply::Error {
                        message:
                            "reserved agent creation requires an exact destination ownership fence"
                                .into(),
                    };
                }
                (None, Some(_)) => {
                    return SyscallReply::Error {
                        message: "agent ownership proof requires a reserved agent id".into(),
                    };
                }
                (None, None) => (None, None),
            };
            let prio = Priority::new(priority).unwrap_or_else(|| Priority::new(3).unwrap());
            let config = AgentConfig {
                name,
                task,
                llm_provider: provider,
                permission_profile: profile,
                priority: prio,
                sandbox_config: None,
            };
            // A tenant-bound connection creates agents inside its tenant (own
            // namespace + cgroup); otherwise the un-tenanted full path.
            let created = match (tenant, requested_agent_id) {
                (Some(tenant), Some(agent_id)) => {
                    kernel
                        .create_agent_for_tenant_with_id(tenant, agent_id, config)
                        .await
                }
                (Some(tenant), None) => kernel.create_agent_for_tenant(tenant, config).await,
                (None, Some(agent_id)) => kernel.create_agent_full_with_id(agent_id, config).await,
                (None, None) => kernel.create_agent_full(config).await,
            };
            match created {
                Ok(handle) => SyscallReply::AgentCreated {
                    id: handle.id.to_string(),
                },
                Err(e) => SyscallReply::Error {
                    message: e.to_string(),
                },
            }
        }
        Syscall::CloneAgent {
            agent_id,
            child_agent_id,
            child_ownership_proof,
            name,
            drop_capabilities,
        } => {
            let parent = match agent_id.parse::<uuid::Uuid>() {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: "invalid clone parent agent id".into(),
                    }
                }
            };
            if child_agent_id.parse::<uuid::Uuid>().ok() == Some(parent) {
                return SyscallReply::Error {
                    message: "clone child identity must differ from parent".into(),
                };
            }
            let (child, barrier) = match mutation_fence_barrier_for(kernel, &child_agent_id) {
                Ok(value) => value,
                Err(message) => return SyscallReply::Error { message },
            };
            match (
                kernel.context_manager.agent_tenant(parent),
                kernel.context_manager.agent_tenant(child),
            ) {
                (Ok(Some(parent_tenant)), Ok(Some(child_tenant)))
                    if parent_tenant != child_tenant =>
                {
                    return SyscallReply::Error {
                        message: "authorization denied for clone child identity".into(),
                    };
                }
                (Err(error), _) | (_, Err(error)) => {
                    return SyscallReply::Error {
                        message: error.to_string(),
                    }
                }
                _ => {}
            }
            // Reject unrelated existing identities before waiting for a second
            // writer-preferring fence. Reciprocal invalid clone requests must
            // not hold each other's parent readers behind queued writers.
            let digest =
                crate::cloning::clone_attenuation(&drop_capabilities).and_then(|dropped| {
                    crate::context::clone_request_digest(parent, &name, &dropped)
                        .map_err(crate::KernelError::Context)
                });
            let digest = match digest {
                Ok(digest) => digest,
                Err(error) => {
                    return SyscallReply::Error {
                        message: error.to_string(),
                    }
                }
            };
            if let Err(error) = kernel
                .context_manager
                .completed_clone(parent, child, &digest)
            {
                return SyscallReply::Error {
                    message: error.to_string(),
                };
            }
            let _child_fence = barrier.read_owned().await;
            let proof_valid = match child_ownership_proof {
                Some(proof) => kernel
                    .cluster_control
                    .verify_agent_mutation_fence(
                        &child.to_string(),
                        &proof.cluster_id,
                        &proof.owner_node_id,
                        proof.authority_term,
                        proof.authority_generation,
                        proof.fencing_token,
                        proof.proof_expires_at,
                    )
                    .map_err(|error| error.to_string()),
                None => enforce_unfenced_agent_mutation(kernel, &child.to_string()),
            };
            if let Err(message) = proof_valid {
                return SyscallReply::Error { message };
            }
            match kernel
                .clone_agent(parent, child, name, drop_capabilities)
                .await
            {
                Ok(result) => SyscallReply::AgentCloned { result },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ListAgents => {
            // Scope the listing to the bound tenant's agents (from the registry's
            // tenant column) so a tenant-A connection never sees tenant-B agents.
            let ids: Option<std::collections::HashSet<uuid::Uuid>> = tenant.map(|t| {
                kernel
                    .context_manager
                    .list_agents_for_tenant(t)
                    .unwrap_or_default()
                    .into_iter()
                    .collect()
            });
            let agents = kernel
                .agent_manager
                .list_agents(None)
                .into_iter()
                .filter(|a| match &ids {
                    Some(set) => set.contains(&a.id),
                    None => true,
                })
                .map(|a| AgentSummary {
                    id: a.id.to_string(),
                    name: a.name,
                    state: format!("{:?}", a.state),
                })
                .collect();
            SyscallReply::Agents { agents }
        }
        Syscall::PauseAgent { agent_id } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.pause_agent(id).await {
                Ok(state) => match kernel.latest_generation_checkpoint(id) {
                    Ok(checkpoint) => SyscallReply::AgentStatus {
                        state: format!("{state:?}"),
                        checkpoint_id: checkpoint.map(|checkpoint| checkpoint.id.to_string()),
                        resumed_content: None,
                        resumed_tool_calls: None,
                        resumed_tokens: None,
                    },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            },
            Err(_) => SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            },
        },
        Syscall::ResumeAgent { agent_id } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.resume_agent_from_checkpoint(id, None).await {
                Ok((state, output, checkpoint_id)) => SyscallReply::AgentStatus {
                    state: format!("{state:?}"),
                    checkpoint_id: checkpoint_id.map(|id| id.to_string()),
                    resumed_content: output.as_ref().map(|output| output.content.clone()),
                    resumed_tool_calls: output.as_ref().map(|output| output.tool_calls_made),
                    resumed_tokens: output.as_ref().map(|output| output.tokens_used),
                },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            },
            Err(_) => SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            },
        },
        Syscall::StopAgent { agent_id } => {
            dispatch_lifecycle(agent_id, |id| kernel.stop_agent(id)).await
        }
        Syscall::KillAgent { agent_id } => {
            dispatch_lifecycle(agent_id, |id| kernel.kill_agent(id)).await
        }
        Syscall::GetAgentStatus { agent_id } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.get_agent_status(id) {
                Ok(state) => SyscallReply::AgentStatus {
                    state: format!("{state:?}"),
                    checkpoint_id: None,
                    resumed_content: None,
                    resumed_tool_calls: None,
                    resumed_tokens: None,
                },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            },
            Err(_) => SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            },
        },
        Syscall::WaitAgent {
            agent_id,
            timeout_ms,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel
                .wait_agent(id, wire_wait_agent_timeout(timeout_ms))
                .await
            {
                Ok(state) => SyscallReply::AgentStatus {
                    state: format!("{state:?}"),
                    checkpoint_id: None,
                    resumed_content: None,
                    resumed_tool_calls: None,
                    resumed_tokens: None,
                },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            },
            Err(_) => SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            },
        },
        Syscall::ListGenerationCheckpoints { agent_id } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            let tenant = match kernel.context_manager.agent_tenant(id) {
                Ok(Some(tenant)) => tenant,
                Ok(None) => return authorization_error(),
                Err(error) => {
                    return SyscallReply::Error {
                        message: error.to_string(),
                    }
                }
            };
            match kernel
                .context_manager
                .list_generation_checkpoints(&tenant, Some(id))
            {
                Ok(checkpoints) => SyscallReply::GenerationCheckpoints {
                    checkpoints: checkpoints
                        .into_iter()
                        .map(|checkpoint| GenerationCheckpointSummary {
                            id: checkpoint.id.to_string(),
                            agent_id: checkpoint.agent_id.to_string(),
                            version: checkpoint.version,
                            provider_id: checkpoint.provider_id,
                            model_id: checkpoint.model_id,
                            created_at: checkpoint.created_at.to_rfc3339(),
                            expires_at: checkpoint.expires_at.to_rfc3339(),
                        })
                        .collect(),
                },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ResumeGenerationCheckpoint {
            agent_id,
            checkpoint_id,
        } => {
            let parsed = uuid::Uuid::parse_str(&agent_id).and_then(|agent| {
                uuid::Uuid::parse_str(&checkpoint_id).map(|checkpoint| (agent, checkpoint))
            });
            match parsed {
                Ok((agent, checkpoint)) => match kernel
                    .resume_agent_from_checkpoint(agent, Some(checkpoint))
                    .await
                {
                    Ok((state, output, next_checkpoint)) => SyscallReply::AgentStatus {
                        state: format!("{state:?}"),
                        checkpoint_id: next_checkpoint.map(|id| id.to_string()),
                        resumed_content: output.as_ref().map(|output| output.content.clone()),
                        resumed_tool_calls: output.as_ref().map(|output| output.tool_calls_made),
                        resumed_tokens: output.as_ref().map(|output| output.tokens_used),
                    },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                },
                Err(_) => SyscallReply::Error {
                    message: "invalid agent or checkpoint id".into(),
                },
            }
        }
        Syscall::DeleteGenerationCheckpoint {
            agent_id,
            checkpoint_id,
        } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => return authorization_error(),
            };
            let checkpoint = match uuid::Uuid::parse_str(&checkpoint_id) {
                Ok(id) => id,
                Err(_) => return authorization_error(),
            };
            let tenant = match kernel.context_manager.agent_tenant(id) {
                Ok(Some(tenant)) => tenant,
                _ => return authorization_error(),
            };
            match kernel
                .context_manager
                .delete_generation_checkpoint(checkpoint, &tenant)
            {
                Ok(existed) => SyscallReply::GenerationCheckpointDeleted { existed },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::SendMessage { agent_id, message } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.send_message(id, &message).await {
                Ok(out) => SyscallReply::Message {
                    content: out.content,
                    tool_calls: out.tool_calls_made,
                    tokens: out.tokens_used,
                },
                Err(e) => SyscallReply::Error {
                    message: e.to_string(),
                },
            },
            Err(_) => SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            },
        },
        Syscall::SendMessageStream { .. } => SyscallReply::Error {
            message: "streaming requests require the streaming wire transport".into(),
        },
        Syscall::CancelRequest {
            request_id,
            agent_id,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => SyscallReply::RequestCancellation {
                accepted: kernel.cancel_request(id, &request_id),
                request_id,
            },
            Err(_) => SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            },
        },
        Syscall::CallTool {
            agent_id,
            tool,
            args,
        } => dispatch_tool_call(kernel, &agent_id, &tool, &args, None).await,
        Syscall::VfsMounts { agent_id } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_mounts(id) {
                Ok(view) => SyscallReply::VfsMounts { view },
                Err(error) => vfs_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsOpen { agent_id, path } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_open(id, &path).await {
                Ok(handle) => SyscallReply::VfsOpened { handle },
                Err(error) => vfs_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsNamespaceMounts { agent_id } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_namespace_mounts(id) {
                Ok(view) => SyscallReply::VfsNamespaceMounts { view },
                Err(error) => vfs_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsMountEntries { agent_id, path } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_mount_entries(id, &path) {
                Ok(view) => SyscallReply::VfsMounts { view },
                Err(error) => vfs_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsMount {
            agent_id,
            expected_table_id,
            expected_generation,
            path,
            kind,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => {
                match kernel.vfs_mount(id, &expected_table_id, expected_generation, &path, kind) {
                    Ok(view) => SyscallReply::VfsNamespaceMounts { view },
                    Err(error) => vfs_error(error),
                }
            }
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsUnmount {
            agent_id,
            expected_table_id,
            expected_generation,
            path,
            mount_id,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_unmount(
                id,
                &expected_table_id,
                expected_generation,
                &path,
                &mount_id,
            ) {
                Ok(view) => SyscallReply::VfsNamespaceMounts { view },
                Err(error) => vfs_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsInvoke {
            agent_id,
            handle,
            args,
        } => {
            let lease = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => kernel.vfs_acquire(id, &handle),
                Err(_) => Err(crate::vfs::VfsError::NotFound),
            };
            match lease {
                Ok(lease) if lease.is_workspace || lease.is_data => {
                    vfs_error(crate::vfs::VfsError::NotFound)
                }
                Ok(lease) => {
                    dispatch_tool_call(kernel, &agent_id, &lease.name.clone(), &args, Some(lease))
                        .await
                }
                Err(error) => vfs_error(error),
            }
        }
        Syscall::VfsClose { agent_id, handle } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.tool_vfs.close(id, &handle) {
                Ok(()) => SyscallReply::VfsClosed,
                Err(error) => vfs_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsWorkspaceMounts { agent_id } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_workspace_mounts(id) {
                Ok(view) => SyscallReply::VfsMounts { view },
                Err(error) => vfs_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsOpenWorkspace { agent_id, request } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_open_workspace(id, request).await {
                Ok(handle) => SyscallReply::WorkspaceOpened { handle },
                Err(error) => workspace_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsOpenAt {
            agent_id,
            parent,
            request,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_open_at(id, &parent, request).await {
                Ok(handle) => SyscallReply::WorkspaceOpened { handle },
                Err(error) => workspace_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsDupWorkspace {
            agent_id,
            handle,
            rights,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_dup_workspace(id, &handle, rights).await {
                Ok(handle) => SyscallReply::WorkspaceOpened { handle },
                Err(error) => workspace_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsReadWorkspace {
            agent_id,
            handle,
            offset,
            max_bytes,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel
                .vfs_read_workspace(id, &handle, offset, max_bytes)
                .await
            {
                Ok(chunk) => SyscallReply::WorkspaceRead { chunk },
                Err(error) => workspace_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsWriteWorkspace {
            agent_id,
            handle,
            data_base64,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_write_workspace(id, &handle, data_base64).await {
                Ok(written_bytes) => SyscallReply::WorkspaceWritten { written_bytes },
                Err(error) => workspace_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsListWorkspace { agent_id, handle } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_list_workspace(id, &handle).await {
                Ok(data) => SyscallReply::ToolResult { data },
                Err(error) => workspace_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsStatWorkspace { agent_id, handle } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_stat_workspace(id, &handle).await {
                Ok(metadata) => SyscallReply::WorkspaceStat { metadata },
                Err(error) => workspace_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsOpenData {
            agent_id,
            path,
            rights,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_open_data(id, &path, rights).await {
                Ok(handle) => SyscallReply::VfsDataOpened { handle },
                Err(error) => data_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsDupData {
            agent_id,
            handle,
            rights,
        } => match uuid::Uuid::parse_str(&agent_id) {
            Ok(id) => match kernel.vfs_dup_data(id, &handle, rights).await {
                Ok(handle) => SyscallReply::VfsDataOpened { handle },
                Err(error) => data_error(error),
            },
            Err(_) => vfs_error(crate::vfs::VfsError::NotFound),
        },
        Syscall::VfsReadData {
            agent_id,
            handle,
            args,
        } => {
            dispatch_data_call(
                kernel,
                &agent_id,
                &handle,
                crate::vfs::workspace::WorkspaceRight::Read,
                args,
            )
            .await
        }
        Syscall::VfsWriteData {
            agent_id,
            handle,
            args,
        } => {
            dispatch_data_call(
                kernel,
                &agent_id,
                &handle,
                crate::vfs::workspace::WorkspaceRight::Write,
                args,
            )
            .await
        }
        Syscall::VfsListData { agent_id, handle } => {
            dispatch_data_call(
                kernel,
                &agent_id,
                &handle,
                crate::vfs::workspace::WorkspaceRight::List,
                empty_data_args(),
            )
            .await
        }
        Syscall::VfsStatData { agent_id, handle } => {
            dispatch_data_call(
                kernel,
                &agent_id,
                &handle,
                crate::vfs::workspace::WorkspaceRight::Stat,
                empty_data_args(),
            )
            .await
        }
        Syscall::GateStats => {
            let s = kernel.syscall_gate.stats();
            SyscallReply::GateStats {
                allowed: s.allowed,
                denied_capability: s.denied_capability,
                denied_mac: s.denied_mac,
                denied_approval: s.denied_approval,
                denied_cgroup: s.denied_cgroup,
                denied_namespace: s.denied_namespace,
                denied_unknown: s.denied_unknown,
                audited: s.audited,
            }
        }
        Syscall::AgentInfo { agent_id } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.syscall_gate.agent_info(id) {
                Some(info) => SyscallReply::AgentInfo {
                    pid: info.pid,
                    capabilities: info.capabilities,
                    namespaces: info.namespaces,
                },
                None => SyscallReply::Error {
                    message: format!("unknown agent: {agent_id}"),
                },
            }
        }
        Syscall::ListProviders => {
            let providers = kernel
                .connector
                .list_providers()
                .into_iter()
                .map(|p| ProviderSummary {
                    id: p.id,
                    name: p.name,
                    provider_type: format!("{:?}", p.provider_type),
                    available: p.available,
                    circuit_open: p.circuit_open,
                    consecutive_failures: p.consecutive_failures,
                    capabilities: p.capabilities,
                    routing_policy: p.routing_policy,
                    sampled_at: None,
                    probe_duration_ms: None,
                    probe_timed_out: false,
                })
                .collect();
            SyscallReply::Providers { providers }
        }
        Syscall::MemoryStore {
            agent_id,
            content,
            category,
            options,
        } => match memory_store_syscall(kernel, &agent_id, content, category, options).await {
            Ok(id) => SyscallReply::MemoryStored { id },
            Err(message) => SyscallReply::Error { message },
        },
        Syscall::MemoryQuery {
            agent_id,
            query,
            options,
        } => match memory_query_syscall(kernel, &agent_id, &query, options).await {
            Ok(facts) => SyscallReply::Memory { facts },
            Err(message) => SyscallReply::Error { message },
        },
        Syscall::MemoryUpdate {
            agent_id,
            fact_id,
            content,
            options,
        } => match memory_update_syscall(kernel, &agent_id, &fact_id, content, options).await {
            Ok(updated) => SyscallReply::MemoryUpdated { updated },
            Err(message) => SyscallReply::Error { message },
        },
        Syscall::MemoryDelete {
            agent_id,
            fact_id,
            options,
        } => match memory_delete_syscall(kernel, &agent_id, &fact_id, options) {
            Ok(deleted) => SyscallReply::MemoryDeleted { deleted },
            Err(message) => SyscallReply::Error { message },
        },
        Syscall::MemoryConsolidate {
            agent_id,
            action,
            dry_run,
            scope,
            proposal_id,
            keep,
            change_id,
        } => {
            let request = MemoryConsolidateRequest {
                action,
                dry_run,
                scope,
                proposal_id,
                keep,
                change_id,
            };
            match memory_consolidate_syscall(kernel, &agent_id, request).await {
                Ok(result) => SyscallReply::MemoryConsolidation { result },
                Err(message) => SyscallReply::Error { message },
            }
        }
        Syscall::ApprovalRulesList { thread_id } => match uuid::Uuid::parse_str(&thread_id) {
            Ok(thread) => SyscallReply::ApprovalRules {
                rules: kernel.approval_rules(thread),
            },
            Err(_) => SyscallReply::Error {
                message: format!("invalid thread id: {thread_id}"),
            },
        },
        Syscall::ApprovalRuleRevoke { thread_id, rule_id } => {
            match uuid::Uuid::parse_str(&thread_id) {
                Ok(thread) => match kernel.revoke_approval_rule(thread, &rule_id) {
                    Ok(revoked) => SyscallReply::ApprovalRuleRevoked { revoked },
                    Err(error) => SyscallReply::Error {
                        message: format!("approval rule revoke failed: {error}"),
                    },
                },
                Err(_) => SyscallReply::Error {
                    message: format!("invalid thread id: {thread_id}"),
                },
            }
        }
        Syscall::MemoryReindex { agent_id } => {
            let agent_id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.reindex_memory(agent_id) {
                Ok(count) => SyscallReply::MemoryReindexed { count },
                Err(e) => SyscallReply::Error {
                    message: format!("memory reindex failed: {e}"),
                },
            }
        }
        Syscall::StoragePut {
            agent_id,
            key,
            value,
        } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.kv_put(id, &key, &value) {
                Ok(()) => SyscallReply::StorageOk,
                Err(e) => SyscallReply::Error {
                    message: format!("storage put failed: {e}"),
                },
            }
        }
        Syscall::StorageGet { agent_id, key } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.kv_get(id, &key) {
                Ok(value) => SyscallReply::StorageValue { value },
                Err(e) => SyscallReply::Error {
                    message: format!("storage get failed: {e}"),
                },
            }
        }
        Syscall::StorageList { agent_id } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.kv_list(id) {
                Ok(keys) => SyscallReply::StorageKeys { keys },
                Err(e) => SyscallReply::Error {
                    message: format!("storage list failed: {e}"),
                },
            }
        }
        Syscall::ContextPressure { agent_id } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_pressure_stats(id) {
                Ok(stats) => SyscallReply::ContextPressure { stats },
                Err(error) => SyscallReply::Error {
                    message: format!("context pressure inspection failed: {error}"),
                },
            }
        }
        Syscall::StorageDelete { agent_id, key } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.kv_delete(id, &key) {
                Ok(existed) => SyscallReply::StorageDeleted { existed },
                Err(e) => SyscallReply::Error {
                    message: format!("storage delete failed: {e}"),
                },
            }
        }
        Syscall::SnapshotContext { agent_id, label } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.snapshot_context(id, &label) {
                Ok(()) => SyscallReply::SnapshotSaved,
                Err(e) => SyscallReply::Error {
                    message: format!("snapshot failed: {e}"),
                },
            }
        }
        Syscall::RestoreSnapshot { agent_id, label } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.restore_snapshot(id, &label) {
                Ok(ctx) => SyscallReply::SnapshotRestored {
                    tokens: ctx.token_count,
                },
                Err(e) => SyscallReply::Error {
                    message: format!("restore snapshot failed: {e}"),
                },
            }
        }
        Syscall::ListSnapshots { agent_id } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.list_snapshots(id) {
                Ok(labels) => SyscallReply::Snapshots { labels },
                Err(e) => SyscallReply::Error {
                    message: format!("list snapshots failed: {e}"),
                },
            }
        }
        Syscall::DeleteSnapshot { agent_id, label } => {
            let id = match uuid::Uuid::parse_str(&agent_id) {
                Ok(id) => id,
                Err(_) => {
                    return SyscallReply::Error {
                        message: format!("invalid agent id: {agent_id}"),
                    }
                }
            };
            match kernel.context_manager.delete_snapshot(id, &label) {
                Ok(existed) => SyscallReply::SnapshotDeleted { existed },
                Err(e) => SyscallReply::Error {
                    message: format!("delete snapshot failed: {e}"),
                },
            }
        }
        // Authentication is handled at the connection layer (see
        // `SyscallServer::handle`); reaching dispatch means it is accepted.
        Syscall::Authenticate { .. } => SyscallReply::Authenticated,
        // Protocol negotiation is likewise handled in the connection layer; if a
        // Hello reaches dispatch (e.g. the in-process dispatch path), answer with
        // this server's support window rather than re-validating.
        Syscall::Hello { .. } => SyscallReply::Hello {
            protocol_version: PROTOCOL_VERSION,
            min_protocol_version: MIN_PROTOCOL_VERSION,
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            features: crate::wire_contract::WIRE_FEATURES
                .iter()
                .map(|feature| (*feature).to_string())
                .collect(),
        },
        Syscall::DescribeProtocol => SyscallReply::ProtocolDescription {
            description: crate::wire_contract::protocol_description(),
        },
        Syscall::Ping => SyscallReply::Pong,
        Syscall::LoadPackage { manifest_toml } => {
            match crate::agent_package::AgentManifest::from_toml_str(&manifest_toml) {
                Ok(manifest) => {
                    let loaded = match tenant {
                        Some(tenant_id) => {
                            crate::agent_package::load_package_for_tenant(
                                kernel, tenant_id, &manifest,
                            )
                            .await
                        }
                        None => crate::agent_package::load_package(kernel, &manifest).await,
                    };
                    match loaded {
                        Ok(handle) => SyscallReply::AgentCreated {
                            id: handle.id.to_string(),
                        },
                        Err(e) => SyscallReply::Error {
                            message: format!("load package failed: {e}"),
                        },
                    }
                }
                Err(e) => SyscallReply::Error {
                    message: format!("invalid package: {e}"),
                },
            }
        }
        Syscall::TrustPackageKey {
            publisher,
            key_id,
            public_key_hex,
            valid_from,
            valid_until,
            supersedes,
        } => {
            let public_key = match crate::package::archive_from_hex(&public_key_hex) {
                Ok(public_key) => public_key,
                Err(error) => {
                    return SyscallReply::Error {
                        message: error.to_string(),
                    }
                }
            };
            let valid_from = match chrono::DateTime::parse_from_rfc3339(&valid_from) {
                Ok(value) => value.with_timezone(&chrono::Utc),
                Err(_) => {
                    return SyscallReply::Error {
                        message: "invalid package key valid_from timestamp".into(),
                    }
                }
            };
            let valid_until = match valid_until {
                Some(value) => match chrono::DateTime::parse_from_rfc3339(&value) {
                    Ok(value) => Some(value.with_timezone(&chrono::Utc)),
                    Err(_) => {
                        return SyscallReply::Error {
                            message: "invalid package key valid_until timestamp".into(),
                        }
                    }
                },
                None => None,
            };
            match kernel.package_registry.trust_key(
                package_scope,
                package_actor,
                &crate::package::PackageTrustInput {
                    publisher,
                    key_id,
                    public_key,
                    valid_from,
                    valid_until,
                    supersedes,
                },
            ) {
                Ok(()) => SyscallReply::PackageKeyUpdated,
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RevokePackageKey { key_id } => {
            match kernel
                .package_registry
                .revoke_key(package_scope, package_actor, &key_id)
            {
                Ok(()) => SyscallReply::PackageKeyUpdated,
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::PublishPackage { archive_hex } => {
            let archive = match crate::package::archive_from_hex(&archive_hex) {
                Ok(archive) => archive,
                Err(error) => {
                    return SyscallReply::Error {
                        message: error.to_string(),
                    }
                }
            };
            match kernel
                .package_registry
                .publish(package_scope, package_actor, &archive)
            {
                Ok(package) => SyscallReply::PackagePublished { package },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::YankPackage { name, version } => {
            let version = match semver::Version::parse(&version) {
                Ok(version) => version,
                Err(error) => {
                    return SyscallReply::Error {
                        message: format!("invalid package version: {error}"),
                    }
                }
            };
            match kernel
                .package_registry
                .yank(package_scope, package_actor, &name, &version)
            {
                Ok(()) => SyscallReply::PackageMutationComplete,
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::FetchPackage { name, version } => {
            let version = match semver::Version::parse(&version) {
                Ok(version) => version,
                Err(error) => {
                    return SyscallReply::Error {
                        message: format!("invalid package version: {error}"),
                    }
                }
            };
            match kernel
                .package_registry
                .fetch(package_scope, package_actor, &name, &version)
            {
                Ok(archive) => SyscallReply::PackageArchive {
                    archive_hex: crate::package::archive_to_hex(&archive),
                },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::SearchPackages { query } => {
            match kernel
                .package_registry
                .search(package_scope, package_actor, &query)
            {
                Ok(packages) => SyscallReply::Packages { packages },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::InstallPackage { name, requirement } => {
            let requirement = match semver::VersionReq::parse(&requirement) {
                Ok(requirement) => requirement,
                Err(error) => {
                    return SyscallReply::Error {
                        message: format!("invalid package requirement: {error}"),
                    }
                }
            };
            let policy = if tenant.is_some() {
                crate::package::InstallPolicy::tenant_default()
            } else {
                crate::package::InstallPolicy::system_default()
            };
            match kernel.package_registry.install(
                package_scope,
                package_actor,
                &name,
                &requirement,
                &policy,
            ) {
                Ok(package) => SyscallReply::PackageInstalled { package },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RollbackPackage { name } => {
            match kernel
                .package_registry
                .rollback(package_scope, package_actor, &name)
            {
                Ok(package) => SyscallReply::PackageInstalled { package },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RollbackPackageExact {
            name,
            expected_version,
            expected_digest,
        } => {
            let expected_version = match semver::Version::parse(&expected_version) {
                Ok(version) => version,
                Err(error) => {
                    return SyscallReply::Error {
                        message: format!("invalid expected package version: {error}"),
                    };
                }
            };
            match kernel.package_registry.rollback_exact(
                package_scope,
                package_actor,
                &name,
                &expected_version,
                &expected_digest,
            ) {
                Ok(package) => SyscallReply::PackageInstalled { package },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RemovePackage { name } => {
            match kernel
                .package_registry
                .remove(package_scope, package_actor, &name)
            {
                Ok(()) => SyscallReply::PackageMutationComplete,
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RemovePackageExact {
            name,
            expected_version,
            expected_digest,
        } => {
            let expected_version = match semver::Version::parse(&expected_version) {
                Ok(version) => version,
                Err(error) => {
                    return SyscallReply::Error {
                        message: format!("invalid expected package version: {error}"),
                    };
                }
            };
            match kernel.package_registry.remove_exact(
                package_scope,
                package_actor,
                &name,
                &expected_version,
                &expected_digest,
            ) {
                Ok(()) => SyscallReply::PackageMutationComplete,
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ListInstalledPackages => {
            match kernel.package_registry.list_installed(package_scope) {
                Ok(packages) => SyscallReply::InstalledPackages { packages },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RunInstalledPackage { name } => {
            let manifest = match kernel
                .package_registry
                .installed_agent_manifest(package_scope, &name)
            {
                Ok(manifest) => manifest,
                Err(error) => {
                    return SyscallReply::Error {
                        message: error.to_string(),
                    }
                }
            };
            match crate::agent_package::load_package_for_tenant(kernel, package_scope, &manifest)
                .await
            {
                Ok(handle) => SyscallReply::AgentCreated {
                    id: handle.id.to_string(),
                },
                Err(error) => SyscallReply::Error {
                    message: format!("run installed package failed: {error}"),
                },
            }
        }
        Syscall::NodeInfo => {
            let snapshot = crate::metrics::MetricsSnapshot::collect(kernel);
            let control = match kernel.cluster_control.status() {
                Ok(control) => control,
                Err(error) => {
                    return SyscallReply::Error {
                        message: format!("node control unavailable: {error}"),
                    }
                }
            };
            SyscallReply::NodeInfo {
                control: Some(control),
                agent_count: snapshot.agent_count as usize,
                running_agents: snapshot.running_agents as usize,
                live_agents: snapshot.live_agents as usize,
                queued_agents: snapshot.queued_agents as usize,
                paused_agents: snapshot.paused_agents as usize,
                stopped_agents: snapshot.stopped_agents as usize,
                active_turns: snapshot.active_turns as usize,
                waiting_turns: kernel.turn_admission.waiting(),
                turn_capacity: snapshot.turn_capacity as usize,
                llm_requests_in_flight: snapshot.llm_requests_in_flight as usize,
                llm_requests_waiting: snapshot.llm_requests_waiting as usize,
                llm_core_capacity: snapshot.llm_core_capacity as usize,
            }
        }
        Syscall::ProveNodeIdentity { challenge_hex } => {
            match kernel.cluster_control.prove_challenge_hex(&challenge_hex) {
                Ok(signature_hex) => {
                    let identity = kernel.cluster_control.identity();
                    SyscallReply::NodeIdentityProof {
                        node_id: identity.node_id.clone(),
                        fingerprint: identity.fingerprint.clone(),
                        public_key: identity.public_key.clone(),
                        signature_hex,
                    }
                }
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::SetNodeAvailability {
            availability,
            expected_generation,
            reason,
        } => {
            let actor = principal
                .map(|principal| principal.user_id.as_str())
                .unwrap_or("system");
            match kernel.cluster_control.transition(
                availability,
                expected_generation,
                actor,
                &reason,
            ) {
                Ok(control) => SyscallReply::NodeControlUpdated { control },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::SetNodeProfile {
            profile,
            expected_generation,
            reason,
        } => {
            let actor = principal
                .map(|principal| principal.user_id.as_str())
                .unwrap_or("system");
            match kernel
                .cluster_control
                .set_profile(profile, expected_generation, actor, &reason)
            {
                Ok(control) => SyscallReply::NodeControlUpdated { control },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ListNodeControlAudit { limit } => match kernel.cluster_control.audit(limit) {
            Ok(entries) => SyscallReply::NodeControlAudit { entries },
            Err(error) => SyscallReply::Error {
                message: error.to_string(),
            },
        },
        Syscall::IssueClusterJoinChallenge {
            operation_id,
            ttl_seconds,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                let operation_id = authority_operation_id(operation_id);
                let mut challenge_material = b"Starlings replicated join challenge v1".to_vec();
                challenge_material.extend_from_slice(operation_id.as_bytes());
                let challenge_hex = crate::cluster_control::sha256_hex(&challenge_material);
                match commit_delegated_authority(
                    kernel,
                    &authority,
                    AuthorityCommand::IssueJoinChallenge {
                        operation_id,
                        challenge_hex,
                        ttl_seconds,
                        proposed_at: chrono::Utc::now(),
                    },
                )
                .await
                {
                    Ok(AuthorityResponse::JoinChallengeIssued { challenge, .. }) => {
                        SyscallReply::ClusterJoinChallenge { challenge }
                    }
                    Ok(response) => authority_command_error(response),
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.issue_join_challenge(ttl_seconds) {
                    Ok(challenge) => SyscallReply::ClusterJoinChallenge { challenge },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::RegisterClusterMember {
            operation_id,
            registration,
            challenge_hex,
            signature_hex,
            expected_generation,
            reason,
        } => {
            let actor = principal
                .map(|principal| principal.user_id.as_str())
                .unwrap_or("system");
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                let actor = local_authority_actor(kernel);
                match commit_delegated_authority(
                    kernel,
                    &authority,
                    AuthorityCommand::RegisterMember {
                        operation_id: authority_operation_id(operation_id),
                        registration,
                        challenge_hex,
                        signature_hex,
                        expected_generation,
                        authority_min_protocol_version: MIN_PROTOCOL_VERSION,
                        authority_protocol_version: PROTOCOL_VERSION,
                        actor,
                        reason,
                        proposed_at: chrono::Utc::now(),
                    },
                )
                .await
                {
                    Ok(AuthorityResponse::MemberUpdated { member, .. }) => {
                        SyscallReply::ClusterMemberUpdated { member }
                    }
                    Ok(response) => authority_command_error(response),
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.register_member(
                    registration,
                    &challenge_hex,
                    &signature_hex,
                    expected_generation,
                    MIN_PROTOCOL_VERSION,
                    PROTOCOL_VERSION,
                    actor,
                    &reason,
                ) {
                    Ok(member) => SyscallReply::ClusterMemberUpdated { member },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::PrepareClusterMemberCertificateRollout {
            operation_id,
            registration,
            challenge_hex,
            signature_hex,
            expected_generation,
            prepare_ttl_seconds,
            minimum_overlap_seconds,
            reason,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            let Some(authority) = authority else {
                return SyscallReply::Error {
                    message: "certificate rollout requires the replicated cluster_raft authority"
                        .into(),
                };
            };
            let actor = local_authority_actor(kernel);
            match commit_delegated_authority(
                kernel,
                &authority,
                AuthorityCommand::PrepareMemberCertificateRollout {
                    operation_id: authority_operation_id(operation_id),
                    registration,
                    challenge_hex,
                    signature_hex,
                    expected_generation,
                    prepare_ttl_seconds,
                    minimum_overlap_seconds,
                    actor,
                    reason,
                    proposed_at: chrono::Utc::now(),
                },
            )
            .await
            {
                Ok(AuthorityResponse::CertificateRolloutUpdated {
                    member, rollout, ..
                }) => SyscallReply::ClusterCertificateRolloutUpdated { member, rollout },
                Ok(response) => authority_command_error(response),
                Err(error) => authority_io_error(error),
            }
        }
        Syscall::AbortClusterMemberCertificateRollout {
            operation_id,
            node_id,
            expected_generation,
            reason,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            let Some(authority) = authority else {
                return SyscallReply::Error {
                    message: "certificate rollout requires the replicated cluster_raft authority"
                        .into(),
                };
            };
            let actor = local_authority_actor(kernel);
            match commit_delegated_authority(
                kernel,
                &authority,
                AuthorityCommand::AbortMemberCertificateRollout {
                    operation_id: authority_operation_id(operation_id),
                    node_id,
                    expected_generation,
                    actor,
                    reason,
                    proposed_at: chrono::Utc::now(),
                },
            )
            .await
            {
                Ok(AuthorityResponse::CertificateRolloutUpdated {
                    member, rollout, ..
                }) => SyscallReply::ClusterCertificateRolloutUpdated { member, rollout },
                Ok(response) => authority_command_error(response),
                Err(error) => authority_io_error(error),
            }
        }
        Syscall::FinalizeClusterMemberCertificateRollout {
            operation_id,
            node_id,
            expected_generation,
            reason,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            let Some(authority) = authority else {
                return SyscallReply::Error {
                    message: "certificate rollout requires the replicated cluster_raft authority"
                        .into(),
                };
            };
            let actor = local_authority_actor(kernel);
            match commit_delegated_authority(
                kernel,
                &authority,
                AuthorityCommand::FinalizeMemberCertificateRollout {
                    operation_id: authority_operation_id(operation_id),
                    node_id,
                    expected_generation,
                    actor,
                    reason,
                    proposed_at: chrono::Utc::now(),
                },
            )
            .await
            {
                Ok(AuthorityResponse::CertificateRolloutUpdated {
                    member, rollout, ..
                }) => SyscallReply::ClusterCertificateRolloutUpdated { member, rollout },
                Ok(response) => authority_command_error(response),
                Err(error) => authority_io_error(error),
            }
        }
        Syscall::SetClusterMemberState {
            operation_id,
            node_id,
            state,
            expected_generation,
            reason,
        } => {
            let actor = principal
                .map(|principal| principal.user_id.as_str())
                .unwrap_or("system");
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                let actor = local_authority_actor(kernel);
                match commit_delegated_authority(
                    kernel,
                    &authority,
                    AuthorityCommand::SetMemberState {
                        operation_id: authority_operation_id(operation_id),
                        node_id,
                        state,
                        expected_generation,
                        actor,
                        reason,
                        proposed_at: chrono::Utc::now(),
                    },
                )
                .await
                {
                    Ok(AuthorityResponse::MemberUpdated { member, .. }) => {
                        SyscallReply::ClusterMemberUpdated { member }
                    }
                    Ok(response) => authority_command_error(response),
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.set_member_state(
                    &node_id,
                    state,
                    expected_generation,
                    actor,
                    &reason,
                ) {
                    Ok(member) => SyscallReply::ClusterMemberUpdated { member },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::GetClusterMembership => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                match authority.linearizable_view().await {
                    Ok(view) => SyscallReply::ClusterMembership {
                        membership: view.membership,
                    },
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.membership_snapshot() {
                    Ok(membership) => SyscallReply::ClusterMembership { membership },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::ListClusterMembershipAudit { limit } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                match authority.linearizable_view().await {
                    Ok(view) => {
                        let entries = view
                            .membership_audit
                            .into_iter()
                            .rev()
                            .take(limit.clamp(1, 1_000))
                            .collect();
                        SyscallReply::ClusterMembershipAudit { entries }
                    }
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.membership_audit(limit) {
                    Ok(entries) => SyscallReply::ClusterMembershipAudit { entries },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::ListClusterCertificateRolloutAudit { limit } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            let Some(authority) = authority else {
                return SyscallReply::Error {
                    message:
                        "certificate rollout audit requires the replicated cluster_raft authority"
                            .into(),
                };
            };
            match authority.linearizable_view().await {
                Ok(view) => {
                    let entries = view
                        .certificate_rollout_audit
                        .into_iter()
                        .rev()
                        .take(limit.clamp(1, 1_000))
                        .collect();
                    SyscallReply::ClusterCertificateRolloutAudit { entries }
                }
                Err(error) => authority_io_error(error),
            }
        }
        Syscall::ClaimClusterAgentOwnership {
            operation_id,
            agent_id,
            owner_node_id,
            ttl_seconds,
            expected_fencing_token,
            reason,
        } => {
            let actor = principal
                .map(|principal| principal.user_id.as_str())
                .unwrap_or("system");
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                let actor = local_authority_actor(kernel);
                match commit_delegated_authority(
                    kernel,
                    &authority,
                    AuthorityCommand::ClaimOwnership {
                        operation_id: authority_operation_id(operation_id),
                        agent_id,
                        owner_node_id,
                        ttl_seconds,
                        expected_fencing_token,
                        actor,
                        reason,
                        proposed_at: chrono::Utc::now(),
                    },
                )
                .await
                {
                    Ok(AuthorityResponse::OwnershipUpdated { ownership, .. }) => {
                        SyscallReply::ClusterAgentOwnership {
                            ownership: Some(ownership),
                        }
                    }
                    Ok(response) => authority_command_error(response),
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.claim_agent_ownership(
                    &agent_id,
                    &owner_node_id,
                    ttl_seconds,
                    expected_fencing_token,
                    actor,
                    &reason,
                ) {
                    Ok(ownership) => SyscallReply::ClusterAgentOwnership {
                        ownership: Some(ownership),
                    },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::RenewClusterAgentOwnership {
            operation_id,
            agent_id,
            owner_node_id,
            fencing_token,
            ttl_seconds,
            reason,
        } => {
            let actor = principal
                .map(|principal| principal.user_id.as_str())
                .unwrap_or("system");
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                let actor = local_authority_actor(kernel);
                match commit_delegated_authority(
                    kernel,
                    &authority,
                    AuthorityCommand::RenewOwnership {
                        operation_id: authority_operation_id(operation_id),
                        agent_id,
                        owner_node_id,
                        fencing_token,
                        ttl_seconds,
                        actor,
                        reason,
                        proposed_at: chrono::Utc::now(),
                    },
                )
                .await
                {
                    Ok(AuthorityResponse::OwnershipUpdated { ownership, .. }) => {
                        SyscallReply::ClusterAgentOwnership {
                            ownership: Some(ownership),
                        }
                    }
                    Ok(response) => authority_command_error(response),
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.renew_agent_ownership(
                    &agent_id,
                    &owner_node_id,
                    fencing_token,
                    ttl_seconds,
                    actor,
                    &reason,
                ) {
                    Ok(ownership) => SyscallReply::ClusterAgentOwnership {
                        ownership: Some(ownership),
                    },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::ReleaseClusterAgentOwnership {
            operation_id,
            agent_id,
            owner_node_id,
            fencing_token,
            reason,
        } => {
            let actor = principal
                .map(|principal| principal.user_id.as_str())
                .unwrap_or("system");
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                let actor = local_authority_actor(kernel);
                match commit_delegated_authority(
                    kernel,
                    &authority,
                    AuthorityCommand::ReleaseOwnership {
                        operation_id: authority_operation_id(operation_id),
                        agent_id,
                        owner_node_id,
                        fencing_token,
                        actor,
                        reason,
                        proposed_at: chrono::Utc::now(),
                    },
                )
                .await
                {
                    Ok(AuthorityResponse::OwnershipUpdated { ownership, .. }) => {
                        SyscallReply::ClusterAgentOwnership {
                            ownership: Some(ownership),
                        }
                    }
                    Ok(response) => authority_command_error(response),
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel.cluster_control.release_agent_ownership(
                    &agent_id,
                    &owner_node_id,
                    fencing_token,
                    actor,
                    &reason,
                ) {
                    Ok(ownership) => SyscallReply::ClusterAgentOwnership {
                        ownership: Some(ownership),
                    },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::GetClusterAgentOwnership {
            agent_id,
            require_active,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                match authority.linearizable_view().await {
                    Ok(view) => {
                        let authority_time = view.logical_time;
                        let ownership = view
                            .ownerships
                            .into_iter()
                            .find(|ownership| ownership.agent_id == agent_id);
                        if require_active
                            && ownership.as_ref().is_none_or(|ownership| {
                                ownership.state
                                    != crate::cluster_control::ClusterOwnershipState::Active
                                    || ownership.lease_expires_at <= authority_time
                            })
                        {
                            SyscallReply::Error {
                                message:
                                    "agent ownership conflict: lease is absent, released, or expired"
                                        .into(),
                            }
                        } else {
                            SyscallReply::ClusterAgentOwnership { ownership }
                        }
                    }
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel
                    .cluster_control
                    .agent_ownership_with_active_requirement(&agent_id, require_active)
                {
                    Ok(ownership) => SyscallReply::ClusterAgentOwnership { ownership },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::ListClusterAgentOwnerships {
            after_agent_id,
            limit,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                if after_agent_id
                    .as_deref()
                    .is_some_and(|agent_id| uuid::Uuid::parse_str(agent_id).is_err())
                {
                    return SyscallReply::Error {
                        message: "invalid ownership page cursor".into(),
                    };
                }
                match authority.linearizable_view().await {
                    Ok(view) => {
                        let ownerships = view
                            .ownerships
                            .into_iter()
                            .filter(|ownership| {
                                after_agent_id
                                    .as_deref()
                                    .is_none_or(|cursor| ownership.agent_id.as_str() > cursor)
                            })
                            .take(limit.clamp(1, 1_000))
                            .collect();
                        SyscallReply::ClusterAgentOwnerships { ownerships }
                    }
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel
                    .cluster_control
                    .agent_ownerships(after_agent_id.as_deref(), limit)
                {
                    Ok(ownerships) => SyscallReply::ClusterAgentOwnerships { ownerships },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::ListClusterAgentOwnershipAudit { agent_id, limit } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                if agent_id
                    .as_deref()
                    .is_some_and(|agent_id| uuid::Uuid::parse_str(agent_id).is_err())
                {
                    return SyscallReply::Error {
                        message: "invalid cluster ownership agent id".into(),
                    };
                }
                match authority.linearizable_view().await {
                    Ok(view) => {
                        let entries = view
                            .ownership_audit
                            .into_iter()
                            .rev()
                            .filter(|entry| {
                                agent_id
                                    .as_deref()
                                    .is_none_or(|agent_id| entry.agent_id == agent_id)
                            })
                            .take(limit.clamp(1, 1_000))
                            .collect();
                        SyscallReply::ClusterAgentOwnershipAudit { entries }
                    }
                    Err(error) => authority_io_error(error),
                }
            } else {
                match kernel
                    .cluster_control
                    .agent_ownership_audit(agent_id.as_deref(), limit)
                {
                    Ok(entries) => SyscallReply::ClusterAgentOwnershipAudit { entries },
                    Err(error) => SyscallReply::Error {
                        message: error.to_string(),
                    },
                }
            }
        }
        Syscall::InstallAgentMutationFence {
            agent_id,
            cluster_id,
            owner_node_id,
            authority_term,
            authority_generation,
            fencing_token,
            proof_expires_at,
            reason,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                if let Err(error) = verify_quorum_destination_authority(
                    &authority,
                    &agent_id,
                    &cluster_id,
                    &owner_node_id,
                    authority_term,
                    authority_generation,
                    fencing_token,
                    proof_expires_at,
                )
                .await
                {
                    return SyscallReply::Error {
                        message: format!(
                            "replicated authority conflict: destination ownership verification failed: {error}"
                        ),
                    };
                }
            }
            let (parsed_agent, barrier) = match mutation_fence_barrier_for(kernel, &agent_id) {
                Ok(result) => result,
                Err(message) => return SyscallReply::Error { message },
            };
            let _mutation_fence_write = barrier.write().await;
            match kernel.cluster_control.install_agent_mutation_fence(
                &parsed_agent.to_string(),
                &cluster_id,
                &owner_node_id,
                authority_term,
                authority_generation,
                fencing_token,
                proof_expires_at,
                package_actor,
                &reason,
            ) {
                Ok(fence) => SyscallReply::AgentMutationFence { fence: Some(fence) },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RetireAgentMutationFence {
            agent_id,
            cluster_id,
            owner_node_id,
            authority_term,
            authority_generation,
            fencing_token,
            proof_expires_at,
            reason,
        } => {
            let authority = match configured_cluster_authority(kernel) {
                Ok(authority) => authority,
                Err(error) => return authority_io_error(error),
            };
            if let Some(authority) = authority {
                if let Err(error) = verify_quorum_destination_authority(
                    &authority,
                    &agent_id,
                    &cluster_id,
                    &owner_node_id,
                    authority_term,
                    authority_generation,
                    fencing_token,
                    proof_expires_at,
                )
                .await
                {
                    return SyscallReply::Error {
                        message: format!(
                            "replicated authority conflict: destination ownership verification failed: {error}"
                        ),
                    };
                }
            }
            let (parsed_agent, barrier) = match mutation_fence_barrier_for(kernel, &agent_id) {
                Ok(result) => result,
                Err(message) => return SyscallReply::Error { message },
            };
            let _mutation_fence_write = barrier.write().await;
            match kernel.cluster_control.retire_agent_mutation_fence(
                &parsed_agent.to_string(),
                &cluster_id,
                &owner_node_id,
                authority_term,
                authority_generation,
                fencing_token,
                proof_expires_at,
                package_actor,
                &reason,
            ) {
                Ok(fence) => SyscallReply::AgentMutationFence { fence: Some(fence) },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::GetAgentMutationFence { agent_id } => {
            match kernel.cluster_control.agent_mutation_fence(&agent_id) {
                Ok(fence) => SyscallReply::AgentMutationFence { fence },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ListAgentMutationFenceAudit { agent_id, limit } => {
            match kernel
                .cluster_control
                .agent_mutation_fence_audit(agent_id.as_deref(), limit)
            {
                Ok(entries) => SyscallReply::AgentMutationFenceAudit { entries },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::FencedAgentMutation { .. } => unreachable!("fenced mutation is unwrapped above"),
        Syscall::Metrics => {
            let snap = crate::metrics::MetricsSnapshot::collect(kernel);
            SyscallReply::Metrics {
                prometheus: snap.render_prometheus(),
                agent_count: snap.agent_count as usize,
                tokens_consumed: snap.tokens_consumed,
            }
        }
        Syscall::OperatorSnapshot => {
            let state_guard = kernel.operator_control.snapshot_guard().await;
            let allowed_ids: Option<std::collections::HashSet<uuid::Uuid>> = match tenant {
                Some(tenant) => match kernel.context_manager.list_agents_for_tenant(tenant) {
                    Ok(ids) => Some(ids.into_iter().collect()),
                    Err(error) => {
                        return SyscallReply::Error {
                            message: format!("operator snapshot tenant lookup failed: {error}"),
                        };
                    }
                },
                None => None,
            };
            let mut visible_agents = kernel
                .agent_manager
                .list_agents(None)
                .into_iter()
                .filter(|agent| {
                    allowed_ids
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(&agent.id))
                })
                .collect::<Vec<_>>();
            visible_agents.sort_by_key(|agent| agent.id);
            let total_visible_agents = visible_agents.len();
            let scoped_ids = visible_agents
                .iter()
                .map(|agent| agent.id)
                .collect::<Vec<_>>();
            let scoped_gate_decisions = if tenant.is_some() {
                kernel
                    .syscall_gate
                    .aggregate_agent_stats(scoped_ids.iter().copied())
            } else {
                kernel.syscall_gate.stats()
            };
            let snapshot_limit = kernel.operator_control.snapshot_max_agents();
            let agents_truncated = visible_agents.len() > snapshot_limit;
            visible_agents.truncate(snapshot_limit);

            let mut agents = Vec::with_capacity(visible_agents.len());
            for agent in visible_agents {
                let gate = kernel.syscall_gate.agent_info(agent.id);
                let checkpoint_count = kernel
                    .context_manager
                    .agent_tenant(agent.id)
                    .ok()
                    .flatten()
                    .and_then(|tenant| {
                        kernel
                            .context_manager
                            .list_generation_checkpoints(&tenant, Some(agent.id))
                            .ok()
                    })
                    .map_or(0, |checkpoints| checkpoints.len());
                let context_pressure =
                    kernel.context_pressure_stats(agent.id).unwrap_or_else(|_| {
                        ContextPressureStats {
                            agent_id: agent.id,
                            tenant_id: String::new(),
                            active_tokens: 0,
                            budget_tokens: 0,
                            agent_active_tokens: 0,
                            agent_active_limit: 0,
                            tenant_active_tokens: 0,
                            tenant_active_limit: 0,
                            global_active_tokens: 0,
                            global_active_limit: 0,
                            active_rejection_count: 0,
                            spill_count: 0,
                            evicted_messages: 0,
                            stored_spills: 0,
                            stored_spill_bytes: 0,
                            agent_stored_bytes: 0,
                            agent_storage_limit: 0,
                            tenant_stored_bytes: 0,
                            tenant_storage_limit: 0,
                            global_stored_bytes: 0,
                            global_storage_limit: 0,
                            spill_retention_seconds: 0,
                            error_count: 0,
                            last_error: Some("pressure statistics unavailable".into()),
                            updated_at: chrono::Utc::now(),
                        }
                    });
                let namespace_details = gate
                    .as_ref()
                    .map(|info| {
                        info.namespaces
                            .iter()
                            .filter_map(|namespace_id| {
                                kernel.os.namespaces.get(*namespace_id).map(|namespace| {
                                    OperatorNamespaceSnapshot {
                                        id: namespace.id,
                                        kind: format!("{:?}", namespace.ns_type)
                                            .to_ascii_lowercase(),
                                        parent: namespace.parent,
                                    }
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let cgroup = gate
                    .as_ref()
                    .and_then(|info| kernel.cgroups.get(info.cgroup))
                    .map(|group| OperatorCgroupSnapshot {
                        id: group.id,
                        scope: group.quota_scope,
                        tokens_per_minute_limit: group.limits.tokens_per_min,
                        concurrent_tool_limit: group.limits.max_concurrent_tool_calls,
                        context_token_limit: group.limits.max_context_tokens,
                        agent_limit: group.limits.max_agents,
                        active_tool_calls: group.usage.active_tool_calls,
                        context_tokens: group.usage.context_tokens,
                        agent_count: group.usage.agent_count,
                    });
                agents.push(OperatorAgentSnapshot {
                    id: agent.id.to_string(),
                    name: agent.name,
                    state: format!("{:?}", agent.state),
                    priority: agent.priority.value(),
                    scheduler_state: kernel
                        .scheduler
                        .schedule_state(agent.id)
                        .unwrap_or("stopped")
                        .to_string(),
                    sandbox_active: crate::sandbox::SandboxManager::get_sandbox_for_agent(
                        kernel.sandbox_manager.as_ref(),
                        agent.id,
                    )
                    .is_some(),
                    capabilities: gate
                        .as_ref()
                        .map(|info| info.capabilities.clone())
                        .unwrap_or_default(),
                    namespaces: gate
                        .as_ref()
                        .map(|info| info.namespaces.clone())
                        .unwrap_or_default(),
                    namespace_details,
                    cgroup,
                    gate_decisions: kernel.syscall_gate.agent_stats(agent.id),
                    checkpoint_count,
                    context_pressure,
                    latest_usage: kernel.context_manager.latest_usage(agent.id),
                });
            }
            let trusted_system = principal.is_none();
            let services = if trusted_system {
                let mut services = kernel
                    .os
                    .init
                    .lock()
                    .await
                    .list_runtime()
                    .into_iter()
                    .map(|service| OperatorServiceSnapshot {
                        name: service.name,
                        state: format!("{:?}", service.status),
                        agent_id: service.agent_id.map(|id| id.to_string()),
                        restart_count: service.restart_count,
                        last_exit_code: service.last_exit_code,
                        desired_running: service.desired_running,
                        ready: service.ready,
                        healthy: service.healthy,
                        restart_exhausted: service.restart_exhausted,
                        last_failure: service.last_failure,
                        next_restart_at: service.next_restart_at,
                        last_transition_at: service.last_transition_at,
                    })
                    .collect::<Vec<_>>();
                services.sort_by(|a, b| a.name.cmp(&b.name));
                Some(services)
            } else {
                None
            };
            let package_instances =
                match kernel.context_manager.list_loaded_package_instances(tenant) {
                    Ok(packages) => packages,
                    Err(error) => {
                        return SyscallReply::Error {
                            message: format!("operator package view failed: {error}"),
                        };
                    }
                };
            let packages = package_instances
                .into_iter()
                .map(|package| OperatorPackageSnapshot {
                    agent_state: uuid::Uuid::parse_str(&package.agent_id)
                        .ok()
                        .and_then(|agent_id| kernel.agent_manager.get_agent_state(agent_id))
                        .map(|state| format!("{state:?}"))
                        .unwrap_or_else(|| "Unknown".into()),
                    agent_id: package.agent_id,
                    tenant_id: package.tenant_id,
                    name: package.name,
                    provider: package.provider,
                    profile: package.profile,
                    loaded_at: package.loaded_at,
                })
                .collect();
            let tunables = if trusted_system {
                match kernel.operator_control.list() {
                    Ok(tunables) => Some(tunables),
                    Err(error) => {
                        return SyscallReply::Error {
                            message: format!("operator tunable view failed: {error}"),
                        };
                    }
                }
            } else {
                None
            };
            let system_metrics =
                trusted_system.then(|| crate::metrics::MetricsSnapshot::collect(kernel));
            let global_spend_usd = trusted_system.then(|| kernel.budget_enforcer.current_spend());
            drop(state_guard);

            let probe_started = std::time::Instant::now();
            let sampled_at = chrono::Utc::now().to_rfc3339();
            let provider_probe = tokio::time::timeout(
                kernel.operator_control.provider_probe_timeout(),
                kernel.connector.probe_providers(),
            )
            .await;
            let probe_duration_ms =
                u64::try_from(probe_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let providers = match provider_probe {
                Ok(providers) => providers
                    .into_iter()
                    .map(|provider| ProviderSummary {
                        id: provider.id,
                        name: provider.name,
                        provider_type: format!("{:?}", provider.provider_type),
                        available: provider.available,
                        circuit_open: provider.circuit_open,
                        consecutive_failures: provider.consecutive_failures,
                        capabilities: provider.capabilities,
                        routing_policy: provider.routing_policy,
                        sampled_at: Some(sampled_at.clone()),
                        probe_duration_ms: Some(probe_duration_ms),
                        probe_timed_out: false,
                    })
                    .collect(),
                Err(_) => kernel
                    .connector
                    .list_providers()
                    .into_iter()
                    .map(|provider| ProviderSummary {
                        id: provider.id,
                        name: provider.name,
                        provider_type: format!("{:?}", provider.provider_type),
                        available: false,
                        circuit_open: provider.circuit_open,
                        consecutive_failures: provider.consecutive_failures,
                        capabilities: provider.capabilities,
                        routing_policy: provider.routing_policy,
                        sampled_at: Some(sampled_at.clone()),
                        probe_duration_ms: Some(probe_duration_ms),
                        probe_timed_out: true,
                    })
                    .collect(),
            };
            SyscallReply::OperatorSnapshot {
                snapshot: Box::new(OperatorSnapshot {
                    captured_at: chrono::Utc::now().to_rfc3339(),
                    consistency:
                        "structural agent/lifecycle/tunable state is barrier-consistent; counters and provider health are sampled and may advance independently"
                            .into(),
                    scope: tenant
                        .map(|tenant| format!("tenant:{tenant}"))
                        .unwrap_or_else(|| "system".into()),
                    kernel_version: env!("CARGO_PKG_VERSION").into(),
                    protocol_version: PROTOCOL_VERSION,
                    agents,
                    total_visible_agents,
                    agents_truncated,
                    providers,
                    packages,
                    scoped_gate_decisions,
                    tunables,
                    services,
                    system_metrics,
                    global_spend_usd,
                }),
            }
        }
        Syscall::ListOperatorTunables => match kernel.operator_control.list() {
            Ok(tunables) => SyscallReply::OperatorTunables { tunables },
            Err(error) => SyscallReply::Error {
                message: error.to_string(),
            },
        },
        Syscall::SetOperatorTunable {
            name,
            value,
            expected_revision,
        } => {
            let actor = principal
                .map(|principal| {
                    format!(
                        "tenant:{} user:{} role:{}",
                        principal.tenant_id,
                        principal.user_id,
                        principal.role.as_str()
                    )
                })
                .unwrap_or_else(|| "trusted-system".into());
            match kernel
                .operator_control
                .set(&name, value, expected_revision, &actor)
                .await
            {
                Ok(tunable) => SyscallReply::OperatorTunable { tunable },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::RollbackOperatorTunable {
            name,
            target_revision,
            expected_revision,
        } => {
            let actor = principal
                .map(|principal| {
                    format!(
                        "tenant:{} user:{} role:{}",
                        principal.tenant_id,
                        principal.user_id,
                        principal.role.as_str()
                    )
                })
                .unwrap_or_else(|| "trusted-system".into());
            match kernel
                .operator_control
                .rollback(&name, target_revision, expected_revision, &actor)
                .await
            {
                Ok(tunable) => SyscallReply::OperatorTunable { tunable },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ListOperatorTunableAudit { name, limit } => {
            match kernel.operator_control.audit(name.as_deref(), limit) {
                Ok(entries) => SyscallReply::OperatorTunableAudit { entries },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::CreateStorageBackup { backup_root, name } => {
            let context_manager = Arc::clone(&kernel.context_manager);
            let backup_maintenance = Arc::clone(&kernel.backup_maintenance);
            match tokio::task::spawn_blocking(move || {
                backup_maintenance.create_backup(
                    &context_manager,
                    std::path::Path::new(&backup_root),
                    &name,
                )
            })
            .await
            {
                Ok(Ok(manifest)) => SyscallReply::StorageBackupCreated { manifest },
                Ok(Err(error)) => SyscallReply::Error {
                    message: error.to_string(),
                },
                Err(error) => SyscallReply::Error {
                    message: format!("storage backup worker failed: {error}"),
                },
            }
        }
        Syscall::EnforceStorageBackupRetention {
            backup_root,
            keep_latest,
            max_age_seconds,
            dry_run,
            confirm,
        } => {
            if !dry_run && !confirm {
                return SyscallReply::Error {
                    message: "backup retention deletion requires explicit confirmation".into(),
                };
            }
            let context_manager = Arc::clone(&kernel.context_manager);
            match tokio::task::spawn_blocking(move || {
                context_manager.apply_backup_retention(
                    std::path::Path::new(&backup_root),
                    crate::storage::BackupRetentionPolicy {
                        keep_latest,
                        max_age_seconds,
                    },
                    dry_run,
                )
            })
            .await
            {
                Ok(Ok(report)) => SyscallReply::StorageBackupRetention { report },
                Ok(Err(error)) => SyscallReply::Error {
                    message: error.to_string(),
                },
                Err(error) => SyscallReply::Error {
                    message: format!("storage backup retention worker failed: {error}"),
                },
            }
        }
        Syscall::StorageBackupStatus => SyscallReply::StorageBackupStatus {
            maintenance: kernel.backup_maintenance.status(),
        },
        Syscall::StorageDataInventory => SyscallReply::StorageDataInventory {
            inventory: crate::data_inventory::storage_data_inventory(),
        },
        Syscall::ListReceipts {
            agent_id,
            since,
            until,
            limit,
        } => {
            let Ok(id) = uuid::Uuid::parse_str(&agent_id) else {
                return SyscallReply::Error {
                    message: format!("invalid agent id: {agent_id}"),
                };
            };
            let bound = |value: Option<String>| match value {
                None => Ok(None),
                Some(text) => chrono::DateTime::parse_from_rfc3339(&text)
                    .map(|time| Some(time.with_timezone(&chrono::Utc)))
                    .map_err(|_| format!("invalid RFC 3339 time: {text}")),
            };
            let range = crate::receipt::ReceiptRange {
                since: match bound(since) {
                    Ok(since) => since,
                    Err(message) => return SyscallReply::Error { message },
                },
                until: match bound(until) {
                    Ok(until) => until,
                    Err(message) => return SyscallReply::Error { message },
                },
                limit,
            };
            match kernel.list_receipts(id, &range) {
                Ok(receipts) => SyscallReply::Receipts { receipts },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ExportReceipt {
            agent_id,
            receipt_id,
            request_id,
        } => {
            let Ok(id) = uuid::Uuid::parse_str(&agent_id) else {
                return SyscallReply::Error {
                    message: format!("invalid agent id: {agent_id}"),
                };
            };
            let exported = match (receipt_id, request_id) {
                // The caller was authorized for `agent_id`; a receipt of any
                // other agent is reported exactly like a missing one.
                (Some(receipt_id), None) => match kernel.receipt_agent(&receipt_id) {
                    Ok(Some(owner)) if owner == id => kernel.export_receipt(&receipt_id).map(Some),
                    Ok(_) => Ok(None),
                    Err(error) => Err(error),
                },
                (None, Some(request_id)) => kernel.receipt_for_request(id, &request_id),
                _ => {
                    return SyscallReply::Error {
                        message: "give exactly one of receipt_id and request_id".into(),
                    }
                }
            };
            match exported.map(|bytes| bytes.map(String::from_utf8)) {
                Ok(Some(Ok(envelope))) => SyscallReply::Receipt { envelope },
                Ok(Some(Err(_))) => SyscallReply::Error {
                    message: "stored receipt is not UTF-8".into(),
                },
                Ok(None) | Err(crate::receipt::ReceiptError::NotFound) => SyscallReply::Error {
                    message: "receipt not found".into(),
                },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ReceiptPublicKey => match kernel.receipt_public_key() {
            Ok(key) => SyscallReply::ReceiptPublicKey {
                public_key: String::from_utf8_lossy(&key.to_json()).into_owned(),
            },
            Err(error) => SyscallReply::Error {
                message: error.to_string(),
            },
        },
        Syscall::EraseData { target, confirm } => {
            if !confirm {
                return SyscallReply::Error {
                    message: "data erasure requires explicit confirmation".into(),
                };
            }
            let erased = match target {
                DataErasureTarget::Agent { agent_id } => match uuid::Uuid::parse_str(&agent_id) {
                    Ok(agent_id) => kernel.erase_agent_data(agent_id).await,
                    Err(_) => {
                        return SyscallReply::Error {
                            message: format!("invalid agent id: {agent_id}"),
                        }
                    }
                },
                DataErasureTarget::User { user_id } => kernel.erase_user_data(&user_id).await,
                DataErasureTarget::Tenant { tenant_id } => {
                    kernel.erase_tenant_data(&tenant_id).await
                }
            };
            match erased {
                Ok(receipt) => SyscallReply::DataErased { receipt },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::ListServices => SyscallReply::Services {
            services: kernel.list_services().await,
        },
        Syscall::StartService { name } => match kernel.start_service(&name).await {
            Ok(_) => match kernel
                .list_services()
                .await
                .into_iter()
                .find(|service| service.name == name)
            {
                Some(service) => SyscallReply::Service { service },
                None => SyscallReply::Error {
                    message: format!("service '{name}' disappeared after start"),
                },
            },
            Err(error) => SyscallReply::Error {
                message: error.to_string(),
            },
        },
        Syscall::StopService { name } => match kernel.stop_service(&name).await {
            Ok(()) => match kernel
                .list_services()
                .await
                .into_iter()
                .find(|service| service.name == name)
            {
                Some(service) => SyscallReply::Service { service },
                None => SyscallReply::Error {
                    message: format!("service '{name}' disappeared after stop"),
                },
            },
            Err(error) => SyscallReply::Error {
                message: error.to_string(),
            },
        },
        Syscall::RestartService { name } => match kernel.restart_service(&name).await {
            Ok(_) => match kernel
                .list_services()
                .await
                .into_iter()
                .find(|service| service.name == name)
            {
                Some(service) => SyscallReply::Service { service },
                None => SyscallReply::Error {
                    message: format!("service '{name}' disappeared after restart"),
                },
            },
            Err(error) => SyscallReply::Error {
                message: error.to_string(),
            },
        },
        Syscall::ReloadServices => match kernel.reload_configured_services().await {
            Ok(boot_order) => SyscallReply::ServiceConfigurationReloaded { boot_order },
            Err(error) => SyscallReply::Error {
                message: error.to_string(),
            },
        },
        Syscall::ListServiceHistory { name, limit } => {
            match kernel.list_service_history(name.as_deref(), limit) {
                Ok(entries) => SyscallReply::ServiceHistory { entries },
                Err(error) => SyscallReply::Error {
                    message: error.to_string(),
                },
            }
        }
        Syscall::TurnStart { .. } | Syscall::TurnAttach { .. } => SyscallReply::Error {
            message: "turn streams require the streaming wire transport".into(),
        },
        call @ (Syscall::ThreadStart { .. }
        | Syscall::ThreadResume { .. }
        | Syscall::ThreadFork { .. }
        | Syscall::ThreadCompact { .. }
        | Syscall::ThreadList
        | Syscall::TurnSteer { .. }
        | Syscall::TurnInterrupt { .. }
        | Syscall::TurnStatus { .. }
        | Syscall::ServerRequestAnswer { .. }
        | Syscall::ThreadFilesList { .. }
        | Syscall::ThreadFilesRead { .. }
        | Syscall::ThreadCheckpointsList { .. }
        | Syscall::ThreadRewind { .. }
        | Syscall::ThreadUndo { .. }
        | Syscall::ThreadDryRunTool { .. }
        | Syscall::ThreadSkillsList { .. }
        | Syscall::ThreadSkillSet { .. }) => dispatch_conversation(kernel, call, principal).await,
    }
}

fn conversation_error(error: crate::conversation::ConversationError) -> SyscallReply {
    SyscallReply::TypedError {
        code: error.code,
        message: error.message,
        retryable: error.retryable,
    }
}

fn conversation_caller(principal: Option<&Principal>) -> crate::conversation::ConversationCaller {
    crate::conversation::ConversationCaller {
        principal: principal.cloned(),
    }
}

fn conversation_thread(
    thread_id: &str,
) -> Result<crate::AgentId, crate::conversation::ConversationError> {
    uuid::Uuid::parse_str(thread_id)
        .map_err(|_| crate::conversation::ConversationError::invalid("invalid thread id"))
}

fn conversation_text(
    label: &str,
    text: &str,
    max_bytes: usize,
) -> Result<(), crate::conversation::ConversationError> {
    if text.len() > max_bytes {
        return Err(crate::conversation::ConversationError::invalid(format!(
            "{label} exceeds {max_bytes} bytes"
        )));
    }
    Ok(())
}

fn conversation_id(label: &str, id: &str) -> Result<(), crate::conversation::ConversationError> {
    if id.is_empty()
        || id.len() > crate::conversation::MAX_CONVERSATION_ID_BYTES
        || id.chars().any(char::is_control)
    {
        return Err(crate::conversation::ConversationError::invalid(format!(
            "invalid {label}: expected 1..={} bytes without control characters",
            crate::conversation::MAX_CONVERSATION_ID_BYTES
        )));
    }
    Ok(())
}

/// Validate a conversation operation and translate it for the host. The
/// caller's role and its ownership of the thread's agent were checked by
/// [`authorize`] before this runs.
fn conversation_request(
    kernel: &AgentKernelImpl,
    call: Syscall,
) -> Result<crate::conversation::ConversationRequest, crate::conversation::ConversationError> {
    use crate::conversation::{
        ConversationError, ConversationRequest, MAX_CONVERSATION_TEXT_BYTES, MAX_THREAD_TITLE_BYTES,
    };
    let unfenced = |thread_id: &str| {
        // Cluster-fenced agents are operated through their fenced envelope;
        // the conversation layer is single-node in protocol 2.
        enforce_unfenced_agent_mutation(kernel, thread_id).map_err(ConversationError::conflict)
    };
    Ok(match call {
        Syscall::ThreadStart {
            agent_id,
            title,
            provider,
            profile,
        } => {
            if let Some(title) = title.as_deref() {
                conversation_text("title", title, MAX_THREAD_TITLE_BYTES)?;
            }
            let agent_id = match agent_id {
                Some(agent_id) => {
                    let parsed = conversation_thread(&agent_id)?;
                    unfenced(&parsed.to_string())?;
                    Some(parsed)
                }
                None => None,
            };
            ConversationRequest::ThreadStart {
                agent_id,
                title,
                provider,
                profile,
            }
        }
        Syscall::ThreadResume { thread_id } => ConversationRequest::ThreadResume {
            thread: conversation_thread(&thread_id)?,
        },
        Syscall::ThreadFork { thread_id, title } => {
            if let Some(title) = title.as_deref() {
                conversation_text("title", title, MAX_THREAD_TITLE_BYTES)?;
            }
            let thread = conversation_thread(&thread_id)?;
            unfenced(&thread.to_string())?;
            ConversationRequest::ThreadFork { thread, title }
        }
        Syscall::ThreadCompact { thread_id, focus } => {
            if let Some(focus) = focus.as_deref() {
                conversation_text("focus", focus, MAX_THREAD_TITLE_BYTES)?;
            }
            let thread = conversation_thread(&thread_id)?;
            unfenced(&thread.to_string())?;
            ConversationRequest::ThreadCompact { thread, focus }
        }
        Syscall::ThreadList => ConversationRequest::ThreadList,
        Syscall::TurnSteer {
            thread_id,
            turn_id,
            text,
        } => {
            conversation_id("turn id", &turn_id)?;
            conversation_text("steering message", &text, MAX_CONVERSATION_TEXT_BYTES)?;
            ConversationRequest::TurnSteer {
                thread: conversation_thread(&thread_id)?,
                turn_id,
                text,
            }
        }
        Syscall::TurnInterrupt { thread_id, turn_id } => {
            conversation_id("turn id", &turn_id)?;
            ConversationRequest::TurnInterrupt {
                thread: conversation_thread(&thread_id)?,
                turn_id,
            }
        }
        Syscall::TurnStatus { thread_id } => ConversationRequest::TurnStatus {
            thread: conversation_thread(&thread_id)?,
        },
        Syscall::ServerRequestAnswer {
            thread_id,
            request_id,
            answer,
        } => {
            conversation_id("request id", &request_id)?;
            match &answer {
                crate::conversation::ServerRequestAnswer::Answer { text } => {
                    conversation_text("answer", text, crate::execution::MAX_USER_ANSWER_BYTES)?
                }
                crate::conversation::ServerRequestAnswer::RequestChanges { feedback } => {
                    conversation_text("feedback", feedback, MAX_CONVERSATION_TEXT_BYTES)?
                }
                crate::conversation::ServerRequestAnswer::Deny {
                    reason: Some(reason),
                } => conversation_text("reason", reason, crate::execution::MAX_USER_ANSWER_BYTES)?,
                _ => {}
            }
            ConversationRequest::Answer {
                thread: conversation_thread(&thread_id)?,
                request_id,
                answer,
            }
        }
        Syscall::ThreadFilesList { thread_id } => ConversationRequest::FilesList {
            thread: conversation_thread(&thread_id)?,
        },
        Syscall::ThreadFilesRead { thread_id, name } => {
            conversation_id("file name", &name)?;
            ConversationRequest::FilesRead {
                thread: conversation_thread(&thread_id)?,
                name,
            }
        }
        Syscall::ThreadCheckpointsList { thread_id } => ConversationRequest::CheckpointsList {
            thread: conversation_thread(&thread_id)?,
        },
        Syscall::ThreadRewind {
            thread_id,
            to,
            scope,
            force,
            preview,
        } => {
            let thread = conversation_thread(&thread_id)?;
            if !preview {
                unfenced(&thread.to_string())?;
            }
            ConversationRequest::Rewind {
                thread,
                to: to.map(crate::file_checkpoints::CheckpointId),
                scope,
                options: crate::file_checkpoints::RewindOptions { force, preview },
            }
        }
        Syscall::ThreadUndo {
            thread_id,
            force,
            preview,
        } => {
            let thread = conversation_thread(&thread_id)?;
            if !preview {
                unfenced(&thread.to_string())?;
            }
            ConversationRequest::Undo {
                thread,
                options: crate::file_checkpoints::RewindOptions { force, preview },
            }
        }
        Syscall::ThreadDryRunTool {
            thread_id,
            tool,
            arguments,
        } => {
            conversation_id("tool name", &tool)?;
            let size = serde_json::to_vec(&arguments).map_or(usize::MAX, |bytes| bytes.len());
            if size > MAX_CONVERSATION_TEXT_BYTES {
                return Err(ConversationError::invalid(format!(
                    "arguments exceed {MAX_CONVERSATION_TEXT_BYTES} bytes"
                )));
            }
            ConversationRequest::DryRunTool {
                thread: conversation_thread(&thread_id)?,
                tool,
                arguments,
            }
        }
        Syscall::ThreadSkillsList { thread_id } => ConversationRequest::SkillsList {
            thread: conversation_thread(&thread_id)?,
        },
        Syscall::ThreadSkillSet {
            thread_id,
            name,
            scope,
            enabled,
        } => {
            conversation_id("skill name", &name)?;
            if let Some(scope) = scope.as_deref() {
                conversation_id("skill scope", scope)?;
            }
            let thread = conversation_thread(&thread_id)?;
            unfenced(&thread.to_string())?;
            ConversationRequest::SkillSetEnabled {
                thread,
                name,
                scope,
                enabled,
            }
        }
        _ => return Err(ConversationError::invalid("not a conversation operation")),
    })
}

async fn dispatch_conversation(
    kernel: &AgentKernelImpl,
    call: Syscall,
    principal: Option<&Principal>,
) -> SyscallReply {
    use crate::conversation::{ConversationError, ConversationResponse};
    let Some(host) = kernel.conversation_host() else {
        return conversation_error(ConversationError::unavailable(
            "this server does not host the conversation layer",
        ));
    };
    let request = match conversation_request(kernel, call) {
        Ok(request) => request,
        Err(error) => return conversation_error(error),
    };
    let caller = conversation_caller(principal);
    match host.request(&caller, request).await {
        Ok(ConversationResponse::Thread(thread)) => SyscallReply::Thread { thread },
        Ok(ConversationResponse::Threads(mut threads)) => {
            // A tenant caller lists only the threads of its tenant that it
            // may read (the same fences `authorize` applies to one thread).
            if let Some(principal) = caller.principal.as_ref() {
                threads.retain(|thread| {
                    let Ok(agent) = uuid::Uuid::parse_str(&thread.thread_id) else {
                        return false;
                    };
                    let same_tenant = matches!(
                        kernel.context_manager.agent_tenant(agent),
                        Ok(Some(ref tenant_id)) if tenant_id == &principal.tenant_id
                    );
                    same_tenant
                        && host.thread_owner(agent).is_ok_and(|ownership| {
                            ownership
                                .authorize(&caller, crate::conversation::ThreadAccess::Read)
                                .is_ok()
                        })
                });
            }
            SyscallReply::Threads { threads }
        }
        Ok(ConversationResponse::Compacted(report)) => SyscallReply::ThreadCompacted { report },
        Ok(ConversationResponse::Accepted { accepted }) => SyscallReply::TurnControl { accepted },
        Ok(ConversationResponse::Turn(turn)) => SyscallReply::TurnStatus { turn },
        Ok(ConversationResponse::Answered {
            request_id,
            resolution,
        }) => SyscallReply::ServerRequestAnswered {
            request_id,
            resolution,
        },
        Ok(ConversationResponse::Files(files)) => SyscallReply::ThreadFiles { files },
        Ok(ConversationResponse::File { file, content }) => {
            SyscallReply::ThreadFile { file, content }
        }
        Ok(ConversationResponse::Checkpoints(checkpoints)) => {
            SyscallReply::ThreadCheckpoints { checkpoints }
        }
        Ok(ConversationResponse::Rewound(report)) => SyscallReply::ThreadRewound { report },
        Ok(ConversationResponse::DryRun(verdict)) => SyscallReply::ToolDryRun { verdict },
        Ok(ConversationResponse::Skills(skills)) => SyscallReply::ThreadSkills { skills },
        Ok(ConversationResponse::Skill(skill)) => SyscallReply::ThreadSkill { skill },
        Err(error) => conversation_error(error),
    }
}

/// Authorize a turn stream, hand it to the conversation host and forward its
/// frames on this connection until `turn_completed`. The turn itself runs in
/// the host: a write failure here detaches this client and nothing else.
async fn dispatch_turn_stream<W>(
    kernel: &AgentKernelImpl,
    call: Syscall,
    principal: Option<&Principal>,
    write: &mut W,
    negotiated_version: u32,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    use crate::conversation::{ConversationError, TurnOpen, MAX_CONVERSATION_TEXT_BYTES};
    let (_, action, _) = syscall_policy(&call);
    let subsystem = crate::telemetry::RequestSubsystem::Agent;
    let mut observation = kernel.request_telemetry.start(subsystem);
    let span = tracing::info_span!(
        target: "starlings::request",
        "starlings.request",
        correlation_id = %uuid::Uuid::new_v4(),
        action,
        subsystem = subsystem.as_str(),
        tenant_scoped = principal.is_some()
    );
    let opened = async {
        if negotiated_version < 2 {
            return Err(SyscallReply::Error {
                message: "incompatible wire-protocol version: turn streams require v2".into(),
            });
        }
        let _erasure_read = kernel.erasure_barrier.read().await;
        authorize(kernel, principal, &call).await?;
        enforce_node_admission(kernel, &call).map_err(|message| SyscallReply::Error { message })?;
        let host = kernel.conversation_host().ok_or_else(|| {
            conversation_error(ConversationError::unavailable(
                "this server does not host the conversation layer",
            ))
        })?;
        let (thread_id, turn_id, open) = match call {
            Syscall::TurnStart {
                thread_id,
                turn_id,
                input,
                mode,
                client,
                dry_run,
            } => {
                let thread = conversation_thread(&thread_id).map_err(conversation_error)?;
                conversation_id("turn id", &turn_id).map_err(conversation_error)?;
                conversation_text("input", &input, MAX_CONVERSATION_TEXT_BYTES)
                    .map_err(conversation_error)?;
                enforce_unfenced_agent_mutation(kernel, &thread.to_string())
                    .map_err(|message| SyscallReply::Error { message })?;
                (
                    thread.to_string(),
                    turn_id.clone(),
                    TurnOpen::Start {
                        thread,
                        turn_id,
                        input,
                        mode,
                        client,
                        dry_run,
                    },
                )
            }
            Syscall::TurnAttach {
                thread_id,
                turn_id,
                after_sequence,
            } => {
                let thread = conversation_thread(&thread_id).map_err(conversation_error)?;
                conversation_id("turn id", &turn_id).map_err(conversation_error)?;
                (
                    thread.to_string(),
                    turn_id.clone(),
                    TurnOpen::Attach {
                        thread,
                        turn_id,
                        after_sequence,
                    },
                )
            }
            _ => {
                return Err(SyscallReply::Error {
                    message: "not a turn stream operation".into(),
                })
            }
        };
        let frames = host
            .open_turn(&conversation_caller(principal), open)
            .await
            .map_err(conversation_error)?;
        Ok((thread_id, turn_id, frames))
    }
    .instrument(span.clone())
    .await;
    let (thread_id, turn_id, mut frames) = match opened {
        Ok(opened) => opened,
        Err(reply) => {
            observation.finish(request_outcome(&reply));
            return write_bounded_json(
                write,
                &reply.into_public_wire(negotiated_version),
                MAX_WIRE_FRAME_BYTES,
            )
            .await;
        }
    };
    let mut outcome = crate::telemetry::RequestOutcome::Cancelled;
    let result = async {
        loop {
            let frame =
                tokio::time::timeout(crate::conversation::TURN_KEEPALIVE_INTERVAL, frames.recv())
                    .await;
            let reply = match frame {
                Ok(Some(frame)) => {
                    let terminal = frame.item.is_terminal();
                    let reply = SyscallReply::TurnItem {
                        thread_id: thread_id.clone(),
                        turn_id: turn_id.clone(),
                        sequence: frame.sequence,
                        item: frame.item,
                    };
                    write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
                    if terminal {
                        outcome = crate::telemetry::RequestOutcome::Success;
                        return Ok(());
                    }
                    continue;
                }
                // The host closed the stream without a terminal item.
                Ok(None) => SyscallReply::TypedError {
                    code: WireErrorCode::Unavailable,
                    message: "the turn stream ended without a terminal item".into(),
                    retryable: true,
                },
                Err(_) => SyscallReply::TurnKeepalive {
                    thread_id: thread_id.clone(),
                    turn_id: turn_id.clone(),
                },
            };
            let ended = matches!(reply, SyscallReply::TypedError { .. });
            write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
            if ended {
                outcome = crate::telemetry::RequestOutcome::Failed;
                return Ok(());
            }
        }
    }
    .instrument(span)
    .await;
    observation.finish(outcome);
    result
}

fn public_stream_event(event: crate::execution::StreamEvent) -> Option<MessageStreamEvent> {
    match event {
        crate::execution::StreamEvent::Started { .. } => Some(MessageStreamEvent::Started),
        crate::execution::StreamEvent::Token(delta) => Some(MessageStreamEvent::Token { delta }),
        crate::execution::StreamEvent::ToolCallStarted { name, .. } => {
            Some(MessageStreamEvent::ToolCallStarted { name })
        }
        crate::execution::StreamEvent::ToolCallResult { name, .. } => {
            Some(MessageStreamEvent::ToolCallCompleted { name })
        }
        crate::execution::StreamEvent::ContextPressure {
            active_tokens,
            budget_tokens,
            evicted_messages,
            spill_key,
        } => Some(MessageStreamEvent::ContextPressure {
            active_tokens,
            budget_tokens,
            evicted_messages,
            spill_key,
        }),
        crate::execution::StreamEvent::Done(_)
        | crate::execution::StreamEvent::Cancelled { .. }
        | crate::execution::StreamEvent::Paused { .. }
        // Steering is an in-process surface; the wire protocol has no event
        // for it.
        | crate::execution::StreamEvent::SteeringApplied { .. }
        // Compaction is reported on conversation turns (`context_compacted`)
        // and in the run receipt; the page-out itself is `ContextPressure`.
        | crate::execution::StreamEvent::ContextCompacted(_)
        // User questions are answered in-process; the wire protocol has no
        // event or syscall for them, and wire turns run headless.
        | crate::execution::StreamEvent::UserQuestion { .. }
        // Approval pauses happen only on conversation turns (`turn_start`),
        // which have their own item stream.
        | crate::execution::StreamEvent::ToolApprovalRequested { .. }
        // Waiting for a quota window is opted into by conversation turns
        // only; `SendMessage` streams fail the request instead.
        | crate::execution::StreamEvent::RateLimited { .. }
        | crate::execution::StreamEvent::Error(_) => None,
    }
}

async fn write_public_stream_event<W>(
    write: &mut W,
    request_id: &str,
    sequence: &mut u64,
    event: crate::execution::StreamEvent,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let Some(event) = public_stream_event(event) else {
        return Ok(());
    };
    let reply = SyscallReply::StreamEvent {
        request_id: request_id.to_string(),
        sequence: *sequence,
        event,
    };
    *sequence = sequence.saturating_add(1);
    write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await
}

/// Authorize and drive one live stream on the current connection. The
/// credential lease acquired by the caller remains held until this returns.
async fn dispatch_message_stream<W>(
    kernel: &AgentKernelImpl,
    request_id: String,
    agent_id: String,
    message: String,
    principal: Option<&Principal>,
    write: &mut W,
    negotiated_version: u32,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let correlation_id = uuid::Uuid::new_v4();
    let subsystem = crate::telemetry::RequestSubsystem::Agent;
    let mut observation = kernel.request_telemetry.start(subsystem);
    let started = std::time::Instant::now();
    let span = tracing::info_span!(
        target: "starlings::request",
        "starlings.request",
        correlation_id = %correlation_id,
        action = "agent.send_message_stream",
        subsystem = subsystem.as_str(),
        tenant_scoped = principal.is_some()
    );
    async {
        let kernel_span = tracing::info_span!(
            target: "starlings::request",
            "kernel.dispatch",
            component = "kernel"
        );
        let result = dispatch_message_stream_inner(
            kernel,
            request_id,
            agent_id,
            message,
            None,
            principal,
            write,
            negotiated_version,
        )
        .instrument(tracing::info_span!(
            target: "starlings::request",
            "kernel.component",
            component = "provider"
        ))
        .instrument(kernel_span)
        .await;
        let outcome = match &result {
            Ok(outcome) => *outcome,
            Err(_) => crate::telemetry::RequestOutcome::Cancelled,
        };
        observation.finish(outcome);
        tracing::info!(
            target: "starlings::request",
            outcome = outcome.as_str(),
            duration_ms = started.elapsed().as_secs_f64() * 1_000.0,
            "stream request completed"
        );
        result.map(|_| ())
    }
    .instrument(span)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_fenced_message_stream<W>(
    kernel: &AgentKernelImpl,
    request_id: String,
    agent_id: String,
    message: String,
    fenced_agent_id: String,
    proof: AgentMutationFenceProof,
    principal: Option<&Principal>,
    write: &mut W,
    negotiated_version: u32,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let correlation_id = uuid::Uuid::new_v4();
    let subsystem = crate::telemetry::RequestSubsystem::Agent;
    let mut observation = kernel.request_telemetry.start(subsystem);
    let started = std::time::Instant::now();
    let span = tracing::info_span!(
        target: "starlings::request",
        "starlings.request",
        correlation_id = %correlation_id,
        action = "agent.send_message_stream_fenced",
        subsystem = subsystem.as_str(),
        tenant_scoped = principal.is_some()
    );
    async {
        let result = dispatch_message_stream_inner(
            kernel,
            request_id,
            agent_id,
            message,
            Some((fenced_agent_id, proof)),
            principal,
            write,
            negotiated_version,
        )
        .instrument(tracing::info_span!(
            target: "starlings::request",
            "kernel.component",
            component = "provider"
        ))
        .instrument(tracing::info_span!(
            target: "starlings::request",
            "kernel.dispatch",
            component = "kernel"
        ))
        .await;
        let outcome = match &result {
            Ok(outcome) => *outcome,
            Err(_) => crate::telemetry::RequestOutcome::Cancelled,
        };
        observation.finish(outcome);
        tracing::info!(
            target: "starlings::request",
            outcome = outcome.as_str(),
            duration_ms = started.elapsed().as_secs_f64() * 1_000.0,
            "fenced stream request completed"
        );
        result.map(|_| ())
    }
    .instrument(span)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_message_stream_inner<W>(
    kernel: &AgentKernelImpl,
    request_id: String,
    agent_id: String,
    message: String,
    fence: Option<(String, AgentMutationFenceProof)>,
    principal: Option<&Principal>,
    write: &mut W,
    negotiated_version: u32,
) -> std::io::Result<crate::telemetry::RequestOutcome>
where
    W: AsyncWrite + Unpin,
{
    if negotiated_version < 2 {
        let reply = SyscallReply::Error {
            message: "incompatible wire-protocol version: message streaming requires v2".into(),
        }
        .into_public_wire(negotiated_version);
        write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
        return Ok(crate::telemetry::RequestOutcome::Rejected);
    }
    let call = Syscall::SendMessageStream {
        request_id: request_id.clone(),
        agent_id: agent_id.clone(),
        message: message.clone(),
    };
    let authorization_call = match fence.as_ref() {
        Some((fenced_agent_id, proof)) => Syscall::FencedAgentMutation {
            agent_id: fenced_agent_id.clone(),
            proof: proof.clone(),
            mutation: Box::new(call.clone()),
        },
        None => call.clone(),
    };
    if let Err(reply) = authorize(kernel, principal, &authorization_call).await {
        let outcome = request_outcome(&reply);
        write_bounded_json(
            write,
            &reply.into_public_wire(negotiated_version),
            MAX_WIRE_FRAME_BYTES,
        )
        .await?;
        return Ok(outcome);
    }
    if let Err(message) = enforce_node_admission(kernel, &authorization_call) {
        let reply = SyscallReply::Error { message }.into_public_wire(negotiated_version);
        write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
        return Ok(crate::telemetry::RequestOutcome::Rejected);
    }
    let parsed_agent = match uuid::Uuid::parse_str(&agent_id) {
        Ok(agent) => agent,
        Err(_) => {
            let reply = SyscallReply::Error {
                message: format!("invalid agent id: {agent_id}"),
            }
            .into_public_wire(negotiated_version);
            write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
            return Ok(crate::telemetry::RequestOutcome::Rejected);
        }
    };
    // The raw streaming path bypasses ordinary dispatch after authorization.
    // Hold the same per-agent read barrier for the entire live stream so a
    // token handoff cannot cross an already-admitted provider operation.
    let mutation_fence_barrier = kernel.agent_mutation_fence_barrier(parsed_agent);
    let _mutation_fence_read = mutation_fence_barrier.read_owned().await;
    let request_fence = fence.as_ref().map(|(_, proof)| crate::ActiveRequestFence {
        cluster_id: proof.cluster_id.clone(),
        owner_node_id: proof.owner_node_id.clone(),
        authority_term: proof.authority_term,
        authority_generation: proof.authority_generation,
        fencing_token: proof.fencing_token,
        proof_expires_at: proof.proof_expires_at,
    });
    let fence_result = match fence {
        Some((fenced_agent_id, proof)) => {
            let fenced_agent = uuid::Uuid::parse_str(&fenced_agent_id)
                .map_err(|_| format!("invalid destination fence agent id: {fenced_agent_id}"));
            match fenced_agent {
                Ok(fenced_agent) if fenced_agent == parsed_agent => kernel
                    .cluster_control
                    .verify_agent_mutation_fence(
                        &parsed_agent.to_string(),
                        &proof.cluster_id,
                        &proof.owner_node_id,
                        proof.authority_term,
                        proof.authority_generation,
                        proof.fencing_token,
                        proof.proof_expires_at,
                    )
                    .map_err(|error| error.to_string()),
                Ok(_) => {
                    Err("destination fence agent does not match the nested mutation target".into())
                }
                Err(message) => Err(message),
            }
        }
        None => enforce_unfenced_agent_mutation(kernel, &parsed_agent.to_string()),
    };
    if let Err(message) = fence_result {
        let reply = SyscallReply::Error { message }.into_public_wire(negotiated_version);
        write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
        return Ok(crate::telemetry::RequestOutcome::Rejected);
    }
    if request_id.is_empty() || request_id.len() > 128 {
        let reply = SyscallReply::Error {
            message: "invalid request id: expected 1..=128 bytes".into(),
        }
        .into_public_wire(negotiated_version);
        write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
        return Ok(crate::telemetry::RequestOutcome::Rejected);
    }

    // A bounded channel makes the socket writer the backpressure boundary:
    // provider/executor production cannot outrun a slow client without bound.
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(STREAM_EVENT_BUFFER_CAPACITY);
    let run = kernel.send_message_stream_with_fence(
        parsed_agent,
        &message,
        &request_id,
        events_tx,
        request_fence,
    );
    tokio::pin!(run);
    let mut sequence = 0_u64;
    let mut events_open = true;

    enum StreamStep {
        Event(Option<crate::execution::StreamEvent>),
        Finished(Result<crate::execution::AgentOutput, crate::KernelError>),
    }

    loop {
        let step = tokio::time::timeout(WIRE_REQUEST_TIMEOUT, async {
            tokio::select! {
                biased;
                event = events_rx.recv(), if events_open => StreamStep::Event(event),
                result = &mut run => StreamStep::Finished(result),
            }
        })
        .await;

        let step = match step {
            Ok(step) => step,
            Err(_) => {
                kernel.cancel_request(parsed_agent, &request_id);
                // Cancellation-aware providers normally settle immediately.
                // Bound cleanup before the connection is released.
                let _ = tokio::time::timeout(WIRE_HANDSHAKE_TIMEOUT, &mut run).await;
                let reply = SyscallReply::StreamFailed {
                    request_id: request_id.clone(),
                    code: WireErrorCode::Timeout,
                    message: "stream request timed out".into(),
                    retryable: true,
                };
                write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
                return Ok(crate::telemetry::RequestOutcome::TimedOut);
            }
        };

        match step {
            StreamStep::Event(Some(event)) => {
                if let Err(error) =
                    write_public_stream_event(write, &request_id, &mut sequence, event).await
                {
                    kernel.cancel_request(parsed_agent, &request_id);
                    return Err(error);
                }
            }
            StreamStep::Event(None) => events_open = false,
            StreamStep::Finished(result) => {
                // A fast provider can finish in the same scheduler poll that
                // enqueues its events. Drain every already-buffered event
                // before the terminal frame to preserve the sequence contract.
                while let Ok(event) = events_rx.try_recv() {
                    if let Err(error) =
                        write_public_stream_event(write, &request_id, &mut sequence, event).await
                    {
                        kernel.cancel_request(parsed_agent, &request_id);
                        return Err(error);
                    }
                }
                let reply = match result {
                    Ok(output) => SyscallReply::StreamCompleted {
                        request_id: request_id.clone(),
                        content: output.content,
                        tool_calls: output.tool_calls_made,
                        tokens: output.tokens_used,
                    },
                    Err(error) => {
                        let message = error.to_string();
                        let (code, retryable) = WireErrorCode::classify(&message);
                        SyscallReply::StreamFailed {
                            request_id: request_id.clone(),
                            code,
                            message,
                            retryable,
                        }
                    }
                };
                let outcome = request_outcome(&reply);
                write_bounded_json(write, &reply, MAX_WIRE_FRAME_BYTES).await?;
                return Ok(outcome);
            }
        }
    }
}

/// Map a wire category string onto a [`FactCategory`], defaulting to `Fact`.
fn parse_fact_category(s: Option<&str>) -> FactCategory {
    s.and_then(FactCategory::parse)
        .unwrap_or(FactCategory::Fact)
}

fn memory_agent(agent_id: &str) -> Result<uuid::Uuid, String> {
    uuid::Uuid::parse_str(agent_id).map_err(|_| format!("invalid agent id: {agent_id}"))
}

fn memory_fact_id(fact_id: &str) -> Result<uuid::Uuid, String> {
    uuid::Uuid::parse_str(fact_id).map_err(|_| format!("invalid fact id: {fact_id}"))
}

fn memory_scope(
    kernel: &AgentKernelImpl,
    agent: uuid::Uuid,
    scope: &str,
) -> Result<crate::context::MemoryScope, String> {
    let project = kernel
        .context_manager
        .memory_project(agent)
        .map_err(|error| format!("memory scope lookup failed: {error}"))?;
    crate::context::MemoryScope::parse(scope, project.as_deref()).ok_or_else(|| {
        format!("invalid memory scope '{scope}': use global, agent, project or project:KEY")
    })
}

fn memory_confidence(confidence: Option<u8>) -> Result<Option<u8>, String> {
    match confidence {
        Some(value) if value > 100 => Err("confidence must be from 0 to 100".into()),
        other => Ok(other),
    }
}

async fn memory_store_syscall(
    kernel: &AgentKernelImpl,
    agent_id: &str,
    content: String,
    category: Option<String>,
    options: MemoryStoreOptions,
) -> Result<String, String> {
    use crate::context::{MemoryScope, MemorySource, NewMemory};
    let agent = memory_agent(agent_id)?;
    if let Some(entry) = options.import_entry {
        let entry: Fact = serde_json::from_value(entry)
            .map_err(|error| format!("invalid memory entry to import: {error}"))?;
        let ids = kernel
            .context_manager
            .import_memory(agent, vec![entry], options.trusted.unwrap_or(false))
            .await
            .map_err(|error| format!("memory import failed: {error}"))?;
        return ids
            .first()
            .map(uuid::Uuid::to_string)
            .ok_or_else(|| "the entry is not active or has no content; nothing imported".into());
    }
    if let Some(name) = category.as_deref() {
        if FactCategory::parse(name).is_none() && !name.trim().is_empty() {
            // Older clients could send any string and get `fact`; keep that.
            tracing::debug!(category = name, "unknown memory category stored as fact");
        }
    }
    let kind = parse_fact_category(category.as_deref());
    let scope = match options.scope.as_deref() {
        Some(scope) => memory_scope(kernel, agent, scope)?,
        None => MemoryScope::Agent,
    };
    let mut memory = if options.user_stated.unwrap_or(false) {
        NewMemory::from_user(content, kind, scope)
    } else {
        NewMemory::unverified(content, kind, scope, MemorySource::Import { origin: None })
    };
    if let Some(confidence) = memory_confidence(options.confidence)? {
        memory.confidence = Some(confidence);
    }
    kernel
        .context_manager
        .remember(agent, memory)
        .await
        .map(|fact| fact.id.to_string())
        .map_err(|error| format!("memory store failed: {error}"))
}

async fn memory_query_syscall(
    kernel: &AgentKernelImpl,
    agent_id: &str,
    query: &str,
    options: MemoryQueryOptions,
) -> Result<Vec<FactSummary>, String> {
    let agent = memory_agent(agent_id)?;
    if let Some(fact_id) = options.fact_id.as_deref() {
        let fact_id = memory_fact_id(fact_id)?;
        let Some(fact) = kernel
            .context_manager
            .get_memory(agent, fact_id)
            .map_err(|error| format!("memory query failed: {error}"))?
        else {
            return Ok(Vec::new());
        };
        let mut summary = FactSummary::of(fact);
        summary.history = Some(
            kernel
                .context_manager
                .memory_history(agent, fact_id)
                .map_err(|error| format!("memory query failed: {error}"))?,
        );
        return Ok(vec![summary]);
    }
    let kinds = options
        .kinds
        .unwrap_or_default()
        .iter()
        .map(|kind| {
            FactCategory::parse(kind).ok_or_else(|| format!("invalid memory kind '{kind}'"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scopes = options
        .scopes
        .map(|scopes| {
            scopes
                .iter()
                .map(|scope| memory_scope(kernel, agent, scope))
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    if options.list.unwrap_or(false) {
        let filter = crate::context::MemoryListFilter {
            kinds,
            scopes,
            limit: options.limit.unwrap_or(0),
        };
        return kernel
            .context_manager
            .list_memory(agent, &filter)
            .map(|facts| facts.into_iter().map(FactSummary::of).collect())
            .map_err(|error| format!("memory query failed: {error}"));
    }
    let mut request = crate::context::MemoryQuery::new(query);
    request.kinds = kinds;
    request.scopes = scopes;
    request.min_confidence = memory_confidence(options.min_confidence)?.unwrap_or(0);
    request.include_untrusted = options.include_untrusted.unwrap_or(true);
    if let Some(limit) = options.limit {
        request.limit = limit;
    }
    kernel
        .context_manager
        .recall_memory(agent, &request)
        .await
        .map(|hits| {
            hits.into_iter()
                .map(|hit| {
                    let mut summary = FactSummary::of(hit.fact);
                    summary.score = Some(hit.score);
                    summary
                })
                .collect()
        })
        .map_err(|error| format!("memory query failed: {error}"))
}

async fn memory_update_syscall(
    kernel: &AgentKernelImpl,
    agent_id: &str,
    fact_id: &str,
    content: String,
    options: MemoryUpdateOptions,
) -> Result<bool, String> {
    use crate::context::{MemoryActor, MemoryRevision};
    let agent = memory_agent(agent_id)?;
    let failed = |error: crate::ContextError| format!("memory update failed: {error}");
    if let Some(history_id) = options.restore_history_id {
        return kernel
            .context_manager
            .restore_memory(agent, history_id)
            .await
            .map(|restored| restored.is_some())
            .map_err(failed);
    }
    let fact_id = memory_fact_id(fact_id)?;
    let mut changed = false;
    let revision = MemoryRevision {
        content: (!content.is_empty()).then_some(content),
        confidence: memory_confidence(options.confidence)?,
    };
    if revision.content.is_some() || revision.confidence.is_some() {
        let actor = if options.user_stated.unwrap_or(false) {
            MemoryActor::User
        } else {
            MemoryActor::Client
        };
        changed = kernel
            .context_manager
            .revise_memory(agent, fact_id, &revision, &actor)
            .map_err(failed)?
            .is_some();
        if !changed {
            return Ok(false);
        }
    }
    if options.confirm.unwrap_or(false) {
        changed = kernel
            .context_manager
            .confirm_memory(agent, fact_id)
            .map_err(failed)?
            .is_some();
    }
    Ok(changed)
}

fn memory_delete_syscall(
    kernel: &AgentKernelImpl,
    agent_id: &str,
    fact_id: &str,
    options: MemoryDeleteOptions,
) -> Result<bool, String> {
    let agent = memory_agent(agent_id)?;
    let fact_id = memory_fact_id(fact_id)?;
    let failed = |error: crate::ContextError| format!("memory delete failed: {error}");
    if options.erase.unwrap_or(false) {
        return kernel
            .context_manager
            .erase_memory_entry(agent, fact_id)
            .map(|receipt| receipt.is_some())
            .map_err(failed);
    }
    match options.reason.as_deref() {
        // The original delete acts on the agent's own entries only.
        None => kernel
            .context_manager
            .delete_fact(agent, fact_id)
            .map_err(failed),
        Some(reason) => kernel
            .context_manager
            .retract_memory(agent, fact_id, reason, &crate::context::MemoryActor::User)
            .map_err(failed),
    }
}

struct MemoryConsolidateRequest {
    action: Option<String>,
    dry_run: Option<bool>,
    scope: Option<String>,
    proposal_id: Option<String>,
    keep: Option<String>,
    change_id: Option<String>,
}

async fn memory_consolidate_syscall(
    kernel: &AgentKernelImpl,
    agent_id: &str,
    request: MemoryConsolidateRequest,
) -> Result<serde_json::Value, String> {
    use crate::context::{ConsolidationOptions, NoJudge, ProposalStatus};
    let agent = memory_agent(agent_id)?;
    let failed = |error: crate::ContextError| format!("memory consolidation failed: {error}");
    let encode = |value: Result<serde_json::Value, serde_json::Error>| {
        value.map_err(|error| format!("memory consolidation failed: {error}"))
    };
    let proposal = |id: Option<&str>| {
        id.ok_or_else(|| "proposal_id is required".to_string())
            .and_then(|id| {
                uuid::Uuid::parse_str(id).map_err(|_| format!("invalid proposal id: {id}"))
            })
    };
    match request.action.as_deref().unwrap_or("run") {
        "run" => {
            let scope = request
                .scope
                .as_deref()
                .map(|scope| memory_scope(kernel, agent, scope))
                .transpose()?;
            let options = ConsolidationOptions {
                dry_run: request.dry_run.unwrap_or(false),
                ..ConsolidationOptions::default()
            };
            // No model is consulted over the wire: the pass merges, ages and
            // proposes deterministically. Contradiction checks need a judge
            // supplied through the kernel API.
            let report = kernel
                .consolidate_memory(agent, scope, &options, &NoJudge)
                .await
                .map_err(|error| format!("memory consolidation failed: {error}"))?;
            encode(serde_json::to_value(report))
        }
        "proposals" => encode(serde_json::to_value(
            kernel
                .context_manager
                .list_memory_proposals(agent, Some(ProposalStatus::Pending))
                .map_err(failed)?,
        )),
        "apply" => {
            let keep = request
                .keep
                .as_deref()
                .map(memory_fact_id)
                .transpose()?;
            let change = kernel
                .context_manager
                .apply_memory_proposal(agent, proposal(request.proposal_id.as_deref())?, keep)
                .await
                .map_err(failed)?;
            kernel.observability.log_action(
                agent,
                AgentAction {
                    id: uuid::Uuid::new_v4(),
                    action_type: "memory_proposal_applied".into(),
                    description: format!("applied memory proposal as change {}", change.change_id),
                    resources_accessed: vec!["memory".into()],
                    reasoning: None,
                    plan_context: None,
                    timestamp: Utc::now(),
                },
            );
            encode(serde_json::to_value(change))
        }
        "reject" => {
            kernel
                .context_manager
                .reject_memory_proposal(agent, proposal(request.proposal_id.as_deref())?)
                .map_err(failed)?;
            Ok(serde_json::json!({"rejected": true}))
        }
        "revert" => {
            let change_id = request
                .change_id
                .ok_or_else(|| "change_id is required".to_string())?;
            let restored = kernel
                .context_manager
                .revert_memory_change(agent, &change_id)
                .await
                .map_err(failed)?;
            Ok(serde_json::json!({"reverted": true, "restored": restored}))
        }
        "summaries" => {
            let summaries = kernel
                .context_manager
                .memory_consolidation_summaries(agent, 20)
                .map_err(failed)?;
            Ok(serde_json::json!(summaries
                .into_iter()
                .map(|(id, at, summary)| serde_json::json!({"run_id": id, "at": at, "summary": summary}))
                .collect::<Vec<_>>()))
        }
        other => Err(format!(
            "unknown memory consolidation action '{other}': use run, proposals, apply, reject, revert or summaries"
        )),
    }
}

/// Build a [`rustls::ServerConfig`] (no client auth) from a PEM certificate
/// chain and a PEM private key — the common case for terminating TLS on the
/// syscall server. `cert_pem` may contain a full chain (leaf first); `key_pem`
/// is a PKCS#8, PKCS#1, or SEC1 private key. Pass the result to
/// [`SyscallServer::bind_tls`].
pub fn server_config_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> std::io::Result<rustls::ServerConfig> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

    // Ensure a process-wide crypto provider is installed (idempotent — a second
    // install returns an error we ignore). Lets callers build a config without
    // naming the rustls crypto provider themselves.
    crate::crypto::install_default_crypto_provider();
    let certs = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no certificates found in cert_pem",
        ));
    }
    let key = PrivateKeyDer::pem_slice_iter(key_pem)
        .next()
        .transpose()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no private key found in key_pem",
            )
        })?;
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}

/// Build a mutually authenticated TLS server config from a server certificate,
/// private key, and one or more trusted client CA certificates. Peers that do
/// not present a currently valid certificate chaining to `client_ca_pem` are
/// rejected during the TLS handshake, before any syscall bytes are accepted.
pub fn server_config_from_pem_with_client_ca(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> std::io::Result<rustls::ServerConfig> {
    server_config_from_pem_with_client_ca_and_optional_crls(cert_pem, key_pem, client_ca_pem, None)
}

/// Build a mutually authenticated TLS server config that additionally enforces
/// one or more PEM certificate revocation lists for the presented client
/// chain. Revocation status is fail-closed and CRL expiration is enforced.
pub fn server_config_from_pem_with_client_ca_and_crls(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
    client_crl_pem: &[u8],
) -> std::io::Result<rustls::ServerConfig> {
    server_config_from_pem_with_client_ca_and_optional_crls(
        cert_pem,
        key_pem,
        client_ca_pem,
        Some(client_crl_pem),
    )
}

fn server_config_from_pem_with_client_ca_and_optional_crls(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
    client_crl_pem: Option<&[u8]>,
) -> std::io::Result<rustls::ServerConfig> {
    use rustls::pki_types::{
        pem::PemObject, CertificateDer, CertificateRevocationListDer, PrivateKeyDer,
    };

    crate::crypto::install_default_crypto_provider();
    let certs = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no certificates found in cert_pem",
        ));
    }
    let key = PrivateKeyDer::pem_slice_iter(key_pem)
        .next()
        .transpose()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no private key found in key_pem",
            )
        })?;
    let client_ca_certs = CertificateDer::pem_slice_iter(client_ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    if client_ca_certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no certificates found in client_ca_pem",
        ));
    }
    let mut client_roots = rustls::RootCertStore::empty();
    for certificate in client_ca_certs {
        client_roots.add(certificate).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid client CA certificate: {error}"),
            )
        })?;
    }
    let mut verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots));
    if let Some(client_crl_pem) = client_crl_pem {
        let crls = CertificateRevocationListDer::pem_slice_iter(client_crl_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        if crls.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no certificate revocation lists found in client_crl_pem",
            ));
        }
        verifier = verifier.with_crls(crls).enforce_revocation_expiration();
    }
    let verifier = verifier
        .build()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
}

struct TlsReloadState {
    config: RwLock<Arc<rustls::ServerConfig>>,
    generation: AtomicU64,
    generation_tx: watch::Sender<u64>,
}

/// Cloneable control handle for atomically replacing a live TLS listener's
/// certificate, private key, and client-auth trust policy.
///
/// Build and validate a complete [`rustls::ServerConfig`] before calling
/// [`reload`](Self::reload). A successful reload affects new handshakes
/// immediately. Connections admitted under the previous generation finish
/// their current request and are then closed before another request is read,
/// so revoked credentials cannot retain an indefinitely reusable session.
#[derive(Clone)]
pub struct TlsReloadHandle {
    inner: Arc<TlsReloadState>,
}

impl TlsReloadHandle {
    fn new(config: rustls::ServerConfig) -> Self {
        let (generation_tx, _) = watch::channel(1);
        Self {
            inner: Arc::new(TlsReloadState {
                config: RwLock::new(Arc::new(config)),
                generation: AtomicU64::new(1),
                generation_tx,
            }),
        }
    }

    /// Current listener trust generation. Generation one is the configuration
    /// supplied to [`SyscallServer::bind_tls`].
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// Atomically publish a fully validated replacement configuration.
    ///
    /// If generation space is exhausted or the internal lock is poisoned, the
    /// old configuration remains active and no drain notification is emitted.
    pub fn reload(&self, config: rustls::ServerConfig) -> std::io::Result<u64> {
        let mut current = self
            .inner
            .config
            .write()
            .map_err(|_| std::io::Error::other("TLS reload configuration lock is poisoned"))?;
        let generation = self.inner.generation.load(Ordering::Relaxed);
        let next = generation
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("TLS reload generation exhausted"))?;
        *current = Arc::new(config);
        self.inner.generation.store(next, Ordering::Release);
        drop(current);
        self.inner.generation_tx.send_replace(next);
        Ok(next)
    }

    fn snapshot(&self) -> std::io::Result<(u64, Arc<rustls::ServerConfig>, watch::Receiver<u64>)> {
        let config = self
            .inner
            .config
            .read()
            .map_err(|_| std::io::Error::other("TLS reload configuration lock is poisoned"))?;
        let generation = self.inner.generation.load(Ordering::Acquire);
        Ok((
            generation,
            Arc::clone(&config),
            self.inner.generation_tx.subscribe(),
        ))
    }
}

struct TlsConnectionGeneration {
    admitted: u64,
    current: watch::Receiver<u64>,
}

/// The transport a [`SyscallServer`] is bound to.
enum Listener {
    Tcp(TcpListener),
    /// TCP listener whose accepted streams are wrapped in a rustls server-side
    /// TLS session before being handed to the (generic) connection handler.
    Tls(TcpListener, TlsReloadHandle),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

/// A bound kernel syscall server. Construct with [`bind`](Self::bind) (TCP) or
/// [`bind_unix`](Self::bind_unix), optionally [`with_auth_token`](Self::with_auth_token),
/// inspect [`local_addr`](Self::local_addr), then run [`serve`](Self::serve).
pub struct SyscallServer {
    kernel: Arc<AgentKernelImpl>,
    listener: Listener,
    /// When set, a connection must [`Authenticate`](Syscall::Authenticate) with
    /// this token before any other syscall is dispatched.
    auth_token: Option<Arc<String>>,
    connection_limit: Arc<Semaphore>,
    connection_metrics: WireConnectionMetrics,
    idle_timeout: std::time::Duration,
}

impl SyscallServer {
    /// Bind a TCP listener to `addr` (e.g. `"127.0.0.1:0"` for an ephemeral port).
    pub async fn bind(
        kernel: Arc<AgentKernelImpl>,
        addr: impl ToSocketAddrs,
    ) -> std::io::Result<Self> {
        Ok(Self {
            kernel,
            listener: Listener::Tcp(TcpListener::bind(addr).await?),
            auth_token: None,
            connection_limit: Arc::new(Semaphore::new(DEFAULT_WIRE_MAX_CONNECTIONS)),
            connection_metrics: WireConnectionMetrics::with_capacity(DEFAULT_WIRE_MAX_CONNECTIONS),
            idle_timeout: WIRE_IDLE_TIMEOUT,
        })
    }

    /// Bind a Unix-domain-socket listener at `path`. Loopback-equivalent: the
    /// socket's filesystem permissions are the access control, so auth is
    /// optional here (set one anyway with [`with_auth_token`](Self::with_auth_token)
    /// if the path is broadly accessible).
    #[cfg(unix)]
    pub async fn bind_unix(
        kernel: Arc<AgentKernelImpl>,
        path: impl AsRef<std::path::Path>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            kernel,
            listener: Listener::Unix(tokio::net::UnixListener::bind(path)?),
            auth_token: None,
            connection_limit: Arc::new(Semaphore::new(DEFAULT_WIRE_MAX_CONNECTIONS)),
            connection_metrics: WireConnectionMetrics::with_capacity(DEFAULT_WIRE_MAX_CONNECTIONS),
            idle_timeout: WIRE_IDLE_TIMEOUT,
        })
    }

    /// Bind a TLS listener to `addr`, terminating rustls on every accepted TCP
    /// connection before handing the encrypted stream to the same generic
    /// request loop used by the plaintext transports.
    ///
    /// `config` is a fully-built [`rustls::ServerConfig`] (certificate chain +
    /// private key, ALPN, client-auth policy, …). Build it however you like; a
    /// convenience constructor from a PEM cert chain + key is provided by
    /// [`server_config_from_pem`]. Shared-secret auth composes on top — call
    /// [`with_auth_token`](Self::with_auth_token) as usual and the
    /// [`Authenticate`](Syscall::Authenticate) handshake runs *inside* the TLS
    /// session.
    pub async fn bind_tls(
        kernel: Arc<AgentKernelImpl>,
        addr: impl ToSocketAddrs,
        config: rustls::ServerConfig,
    ) -> std::io::Result<Self> {
        Ok(Self {
            kernel,
            listener: Listener::Tls(TcpListener::bind(addr).await?, TlsReloadHandle::new(config)),
            auth_token: None,
            connection_limit: Arc::new(Semaphore::new(DEFAULT_WIRE_MAX_CONNECTIONS)),
            connection_metrics: WireConnectionMetrics::with_capacity(DEFAULT_WIRE_MAX_CONNECTIONS),
            idle_timeout: WIRE_IDLE_TIMEOUT,
        })
    }

    /// Require connections to authenticate with `token` before any other
    /// syscall. Recommended for any non-loopback TCP bind.
    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(Arc::new(token.into()));
        self
    }

    /// Override the number of simultaneously admitted client connections.
    ///
    /// Excess accepted sockets are closed immediately instead of allocating an
    /// unbounded task per peer. A zero value is rejected by clamping it to one.
    pub fn with_connection_limit(mut self, max_connections: usize) -> Self {
        let max_connections = max_connections.max(1);
        self.connection_limit = Arc::new(Semaphore::new(max_connections));
        self.connection_metrics.set_capacity(max_connections);
        self
    }

    /// Return a cloneable read handle for this server's bounded connection
    /// admission counters. Obtain it before moving the server into [`serve`](Self::serve).
    pub fn connection_metrics(&self) -> WireConnectionMetrics {
        self.connection_metrics.clone()
    }

    /// Return the live TLS control handle, or `None` for plaintext/Unix
    /// listeners. Obtain it before moving the server into [`serve`](Self::serve).
    pub fn tls_reload_handle(&self) -> Option<TlsReloadHandle> {
        match &self.listener {
            Listener::Tls(_, handle) => Some(handle.clone()),
            Listener::Tcp(_) => None,
            #[cfg(unix)]
            Listener::Unix(_) => None,
        }
    }

    /// Override the established connection idle deadline.
    ///
    /// The public contract reports the 300-second default. Deployments may
    /// tighten it; zero is clamped to one millisecond.
    pub fn with_idle_timeout(mut self, idle_timeout: std::time::Duration) -> Self {
        self.idle_timeout = idle_timeout.max(std::time::Duration::from_millis(1));
        self
    }

    /// The actually-bound TCP address (resolves an ephemeral `:0` port). Errors
    /// for a Unix-socket server, which has no `SocketAddr`.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        match &self.listener {
            Listener::Tcp(l) => l.local_addr(),
            Listener::Tls(l, _) => l.local_addr(),
            #[cfg(unix)]
            Listener::Unix(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unix-socket server has no SocketAddr",
            )),
        }
    }

    /// Accept connections forever, handling each on its own task. Each
    /// connection is a stream of newline-delimited [`Syscall`] requests.
    pub async fn serve(self) -> std::io::Result<()> {
        let connection_limit = self.connection_limit.clone();
        let connection_metrics = self.connection_metrics.clone();
        let idle_timeout = self.idle_timeout;
        // Accepted connections belong to this server lifetime. Dropping an
        // aborted listener cancels its handlers and releases their kernel refs.
        let mut connections = tokio::task::JoinSet::new();
        match self.listener {
            Listener::Tcp(listener) => loop {
                while connections.try_join_next().is_some() {}
                let (stream, _peer) = listener.accept().await?;
                let Ok(connection_permit) = connection_limit.clone().try_acquire_owned() else {
                    connection_metrics.reject();
                    drop(stream);
                    continue;
                };
                let active_connection = connection_metrics.admit();
                let kernel = self.kernel.clone();
                let auth = self.auth_token.clone();
                let connection_metrics = connection_metrics.clone();
                connections.spawn(async move {
                    let _connection_permit = connection_permit;
                    let _active_connection = active_connection;
                    let (read, write) = stream.into_split();
                    if Self::handle(
                        kernel,
                        read,
                        write,
                        auth,
                        idle_timeout,
                        &connection_metrics,
                        None,
                    )
                    .await
                    .is_err()
                    {
                        connection_metrics.io_error();
                    }
                });
            },
            Listener::Tls(listener, reload) => loop {
                while connections.try_join_next().is_some() {}
                let (stream, _peer) = listener.accept().await?;
                let Ok(connection_permit) = connection_limit.clone().try_acquire_owned() else {
                    connection_metrics.reject();
                    drop(stream);
                    continue;
                };
                let active_connection = connection_metrics.admit();
                let kernel = self.kernel.clone();
                let auth = self.auth_token.clone();
                let reload = reload.clone();
                let connection_metrics = connection_metrics.clone();
                connections.spawn(async move {
                    let _connection_permit = connection_permit;
                    let _active_connection = active_connection;
                    let (generation, config, generation_rx) = match reload.snapshot() {
                        Ok(snapshot) => snapshot,
                        Err(_) => {
                            connection_metrics.io_error();
                            return;
                        }
                    };
                    let acceptor = tokio_rustls::TlsAcceptor::from(config);
                    // Perform the rustls handshake; a failed handshake drops the
                    // connection without affecting the accept loop.
                    let tls =
                        match tokio::time::timeout(WIRE_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                            .await
                        {
                            Ok(Ok(tls)) => tls,
                            Ok(Err(_)) => {
                                connection_metrics.io_error();
                                return;
                            }
                            Err(_) => {
                                connection_metrics.timeout(true);
                                return;
                            }
                        };
                    // The TLS stream is one AsyncRead+AsyncWrite object; split it
                    // into halves so it drops into the existing generic handler.
                    let (read, write) = tokio::io::split(tls);
                    if Self::handle(
                        kernel,
                        read,
                        write,
                        auth,
                        idle_timeout,
                        &connection_metrics,
                        Some(TlsConnectionGeneration {
                            admitted: generation,
                            current: generation_rx,
                        }),
                    )
                    .await
                    .is_err()
                    {
                        connection_metrics.io_error();
                    }
                });
            },
            #[cfg(unix)]
            Listener::Unix(listener) => loop {
                while connections.try_join_next().is_some() {}
                let (stream, _peer) = listener.accept().await?;
                let Ok(connection_permit) = connection_limit.clone().try_acquire_owned() else {
                    connection_metrics.reject();
                    drop(stream);
                    continue;
                };
                let active_connection = connection_metrics.admit();
                let kernel = self.kernel.clone();
                let auth = self.auth_token.clone();
                let connection_metrics = connection_metrics.clone();
                connections.spawn(async move {
                    let _connection_permit = connection_permit;
                    let _active_connection = active_connection;
                    let (read, write) = stream.into_split();
                    if Self::handle(
                        kernel,
                        read,
                        write,
                        auth,
                        idle_timeout,
                        &connection_metrics,
                        None,
                    )
                    .await
                    .is_err()
                    {
                        connection_metrics.io_error();
                    }
                });
            },
        }
    }

    /// Serve one connection: a stream of newline-delimited syscalls over any
    /// async read/write pair. Generic over the transport so TCP and Unix sockets
    /// share one code path. When `auth` is set, every syscall before a
    /// successful [`Authenticate`](Syscall::Authenticate) is rejected.
    async fn handle<R, W>(
        kernel: Arc<AgentKernelImpl>,
        read: R,
        mut write: W,
        auth: Option<Arc<String>>,
        idle_timeout: std::time::Duration,
        connection_metrics: &WireConnectionMetrics,
        mut tls_generation: Option<TlsConnectionGeneration>,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut reader = BufReader::new(read);
        // No shared-secret token configured ⇒ authenticated from the start.
        let mut authed = auth.is_none();
        // A client that skips Hello receives the released v1 response shape.
        // Negotiation upgrades only this connection, preserving old clients.
        let mut negotiated_version = MIN_PROTOCOL_VERSION;
        // Connections retain only the credential's SHA-256 identity. The
        // plaintext presented to Authenticate is dropped with that request.
        let mut credential: Option<crate::auth::CredentialIdentity> = None;
        let mut first_frame = true;
        loop {
            let timeout = if first_frame {
                WIRE_HANDSHAKE_TIMEOUT
            } else {
                idle_timeout
            };
            let read = if let Some(generation) = tls_generation.as_mut() {
                if *generation.current.borrow() != generation.admitted {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = generation.current.changed() => {
                        if changed.is_err()
                            || *generation.current.borrow() != generation.admitted
                        {
                            None
                        } else {
                            continue;
                        }
                    },
                    result = tokio::time::timeout(
                        timeout,
                        read_bounded_line(&mut reader, MAX_WIRE_FRAME_BYTES),
                    ) => Some(result),
                }
            } else {
                Some(
                    tokio::time::timeout(
                        timeout,
                        read_bounded_line(&mut reader, MAX_WIRE_FRAME_BYTES),
                    )
                    .await,
                )
            };
            let Some(read) = read else {
                break;
            };
            let line = match read {
                Ok(Ok(Some(line))) => line,
                Ok(Ok(None)) => break,
                Err(_) => {
                    connection_metrics.timeout(first_frame);
                    break;
                }
                Ok(Err(error)) if error.kind() == std::io::ErrorKind::InvalidData => {
                    let reply = SyscallReply::Error {
                        message: format!("bad request: {error}"),
                    }
                    .into_public_wire(negotiated_version);
                    write_bounded_json(&mut write, &reply, MAX_WIRE_FRAME_BYTES).await?;
                    break;
                }
                Ok(Err(error)) => return Err(error),
            };
            first_frame = false;
            if line.trim().is_empty() {
                continue;
            }
            let parsed = serde_json::from_str::<Syscall>(&line);

            // A streaming turn owns this connection until its terminal frame.
            // Cancellation is intentionally sent from another authenticated
            // connection so event ordering on this socket remains unambiguous.
            if authed
                && matches!(
                    &parsed,
                    Ok(Syscall::FencedAgentMutation { mutation, .. })
                        if matches!(mutation.as_ref(), Syscall::SendMessageStream { .. })
                )
            {
                let Ok(Syscall::FencedAgentMutation {
                    agent_id: fenced_agent_id,
                    proof,
                    mutation,
                }) = parsed
                else {
                    unreachable!("fenced stream pattern checked above")
                };
                let Syscall::SendMessageStream {
                    request_id,
                    agent_id,
                    message,
                } = *mutation
                else {
                    unreachable!("nested stream pattern checked above")
                };
                if let Some(identity) = credential.as_ref() {
                    match kernel.acquire_credential_principal(identity).await {
                        Some((resolved, _credential_lease)) => {
                            dispatch_fenced_message_stream(
                                &kernel,
                                request_id,
                                agent_id,
                                message,
                                fenced_agent_id,
                                proof,
                                Some(&resolved),
                                &mut write,
                                negotiated_version,
                            )
                            .await?;
                        }
                        None => {
                            authed = false;
                            credential = None;
                            let reply = SyscallReply::Error {
                                message: "authentication required".into(),
                            }
                            .into_public_wire(negotiated_version);
                            write_bounded_json(&mut write, &reply, MAX_WIRE_FRAME_BYTES).await?;
                        }
                    }
                } else {
                    dispatch_fenced_message_stream(
                        &kernel,
                        request_id,
                        agent_id,
                        message,
                        fenced_agent_id,
                        proof,
                        None,
                        &mut write,
                        negotiated_version,
                    )
                    .await?;
                }
                continue;
            }

            if authed
                && matches!(
                    &parsed,
                    Ok(Syscall::TurnStart { .. } | Syscall::TurnAttach { .. })
                )
            {
                let Ok(call) = parsed else {
                    unreachable!("turn stream pattern checked above")
                };
                if let Some(identity) = credential.as_ref() {
                    match kernel.acquire_credential_principal(identity).await {
                        Some((resolved, _credential_lease)) => {
                            dispatch_turn_stream(
                                &kernel,
                                call,
                                Some(&resolved),
                                &mut write,
                                negotiated_version,
                            )
                            .await?;
                        }
                        None => {
                            authed = false;
                            credential = None;
                            let reply = SyscallReply::Error {
                                message: "authentication required".into(),
                            }
                            .into_public_wire(negotiated_version);
                            write_bounded_json(&mut write, &reply, MAX_WIRE_FRAME_BYTES).await?;
                        }
                    }
                } else {
                    dispatch_turn_stream(&kernel, call, None, &mut write, negotiated_version)
                        .await?;
                }
                continue;
            }

            if authed
                && matches!(
                    &parsed,
                    Ok(Syscall::SendMessageStream {
                        request_id: _,
                        agent_id: _,
                        message: _
                    })
                )
            {
                let Ok(Syscall::SendMessageStream {
                    request_id,
                    agent_id,
                    message,
                }) = parsed
                else {
                    unreachable!("stream pattern checked above")
                };
                if let Some(identity) = credential.as_ref() {
                    match kernel.acquire_credential_principal(identity).await {
                        Some((resolved, _credential_lease)) => {
                            dispatch_message_stream(
                                &kernel,
                                request_id,
                                agent_id,
                                message,
                                Some(&resolved),
                                &mut write,
                                negotiated_version,
                            )
                            .await?;
                        }
                        None => {
                            authed = false;
                            credential = None;
                            let reply = SyscallReply::Error {
                                message: "authentication required".into(),
                            }
                            .into_public_wire(negotiated_version);
                            write_bounded_json(&mut write, &reply, MAX_WIRE_FRAME_BYTES).await?;
                        }
                    }
                } else {
                    dispatch_message_stream(
                        &kernel,
                        request_id,
                        agent_id,
                        message,
                        None,
                        &mut write,
                        negotiated_version,
                    )
                    .await?;
                }
                continue;
            }

            let reply = match parsed {
                // Protocol negotiation. Allowed before auth so a client can
                // confirm compatibility before presenting credentials; has no
                // side effects and never changes authentication state.
                Ok(Syscall::Hello { protocol_version }) => {
                    if (MIN_PROTOCOL_VERSION..=PROTOCOL_VERSION).contains(&protocol_version) {
                        negotiated_version = protocol_version;
                        SyscallReply::Hello {
                            protocol_version: PROTOCOL_VERSION,
                            min_protocol_version: MIN_PROTOCOL_VERSION,
                            server_version: env!("CARGO_PKG_VERSION").to_string(),
                            features: crate::wire_contract::WIRE_FEATURES
                                .iter()
                                .map(|feature| (*feature).to_string())
                                .collect(),
                        }
                    } else {
                        SyscallReply::Error {
                            message: format!(
                                "incompatible wire-protocol version: client speaks v{protocol_version}, \
                                 server supports v{MIN_PROTOCOL_VERSION}..=v{PROTOCOL_VERSION}"
                            ),
                        }
                    }
                }
                Ok(Syscall::DescribeProtocol) => SyscallReply::ProtocolDescription {
                    description: crate::wire_contract::protocol_description(),
                },
                // Authentication accepts two credentials, tried in order:
                //   1. the server's shared secret (unchanged legacy path), and
                //   2. an AuthSystem API key / session token, which additionally
                //      binds this connection to the credential's tenant.
                Ok(Syscall::Authenticate { token }) => {
                    // Authentication is replacement, not an additive operation:
                    // any failed attempt leaves the connection unauthenticated.
                    authed = false;
                    credential = None;
                    // An AuthSystem credential always wins first so that the
                    // connection binds to its tenant — even on an open server.
                    if let Some(principal) = kernel.resolve_principal(&token).await {
                        authed = true;
                        credential = Some(
                            principal
                                .credential
                                .expect("wire-authenticated principals carry credential identity"),
                        );
                        SyscallReply::Authenticated
                    } else {
                        // Otherwise fall back to the legacy shared-secret check
                        // (or accept outright when no secret is configured).
                        let shared_ok = match &auth {
                            Some(expected) => token == **expected,
                            // An open server is already a trusted-system mode;
                            // presenting an unknown credential must never turn
                            // it into a new system credential or let a revoked
                            // tenant token escape back to unscoped authority.
                            None => false,
                        };
                        if shared_ok {
                            authed = true;
                            credential = None;
                            SyscallReply::Authenticated
                        } else {
                            SyscallReply::Error {
                                message: "authentication failed".into(),
                            }
                        }
                    }
                }
                // Protocol-v2 liveness probe. It is deliberately safe before
                // authentication and has no effect beyond proving application
                // responsiveness and starting the next idle-deadline window.
                Ok(Syscall::Ping) if negotiated_version >= 2 => SyscallReply::Pong,
                Ok(Syscall::Ping) => SyscallReply::Error {
                    message: "incompatible wire-protocol version: v2 is required for ping".into(),
                },
                Ok(_) if !authed => SyscallReply::Error {
                    message: "authentication required".into(),
                },
                Ok(call)
                    if negotiated_version < 2
                        && matches!(
                            &call,
                            Syscall::SendMessageStream { .. }
                                | Syscall::CancelRequest { .. }
                                | Syscall::CreateAgent {
                                    agent_id: Some(_),
                                    ..
                                }
                                | Syscall::ProveNodeIdentity { .. }
                                | Syscall::SetNodeAvailability { .. }
                                | Syscall::SetNodeProfile { .. }
                                | Syscall::ListNodeControlAudit { .. }
                                | Syscall::IssueClusterJoinChallenge { .. }
                                | Syscall::RegisterClusterMember { .. }
                                | Syscall::PrepareClusterMemberCertificateRollout { .. }
                                | Syscall::AbortClusterMemberCertificateRollout { .. }
                                | Syscall::FinalizeClusterMemberCertificateRollout { .. }
                                | Syscall::SetClusterMemberState { .. }
                                | Syscall::GetClusterMembership
                                | Syscall::ListClusterMembershipAudit { .. }
                                | Syscall::ListClusterCertificateRolloutAudit { .. }
                                | Syscall::ClaimClusterAgentOwnership { .. }
                                | Syscall::RenewClusterAgentOwnership { .. }
                                | Syscall::ReleaseClusterAgentOwnership { .. }
                                | Syscall::GetClusterAgentOwnership { .. }
                                | Syscall::ListClusterAgentOwnerships { .. }
                                | Syscall::ListClusterAgentOwnershipAudit { .. }
                                | Syscall::ThreadStart { .. }
                                | Syscall::ThreadResume { .. }
                                | Syscall::ThreadFork { .. }
                                | Syscall::ThreadCompact { .. }
                                | Syscall::ThreadList
                                | Syscall::TurnSteer { .. }
                                | Syscall::TurnInterrupt { .. }
                                | Syscall::TurnStatus { .. }
                                | Syscall::ServerRequestAnswer { .. }
                                | Syscall::ThreadFilesList { .. }
                                | Syscall::ThreadFilesRead { .. }
                                | Syscall::ApprovalRulesList { .. }
                                | Syscall::ApprovalRuleRevoke { .. }
                                | Syscall::ThreadCheckpointsList { .. }
                                | Syscall::ThreadRewind { .. }
                                | Syscall::ThreadUndo { .. }
                                | Syscall::ThreadDryRunTool { .. }
                                | Syscall::ThreadSkillsList { .. }
                                | Syscall::ThreadSkillSet { .. }
                        ) =>
                {
                    SyscallReply::Error {
                        message:
                            "incompatible wire-protocol version: v2 is required for this operation"
                                .into(),
                    }
                }
                Ok(call) => {
                    // Re-resolve tenant credentials for every request under a
                    // short auth read lock. A per-credential lease remains alive
                    // through dispatch, so same-credential revocation is
                    // linearizable without blocking unrelated auth writes.
                    if let Some(identity) = credential.as_ref() {
                        match kernel.acquire_credential_principal(identity).await {
                            Some((resolved, credential_lease)) => {
                                // An authorized self-revocation cannot retain
                                // the very lease its kernel drain waits for.
                                // Other calls keep their lease through dispatch;
                                // other in-flight requests still must drain.
                                let mut credential_lease = Some(credential_lease);
                                if revokes_calling_credential(&call, &resolved)
                                    && authorize(&kernel, Some(&resolved), &call).await.is_ok()
                                {
                                    credential_lease.take();
                                }
                                match tokio::time::timeout(
                                    WIRE_REQUEST_TIMEOUT,
                                    dispatch_scoped(&kernel, call, Some(&resolved)),
                                )
                                .await
                                {
                                    Ok(reply) => reply,
                                    Err(_) => SyscallReply::Error {
                                        message: "syscall timed out".into(),
                                    },
                                }
                            }
                            None => {
                                authed = false;
                                credential = None;
                                SyscallReply::Error {
                                    message: "authentication required".into(),
                                }
                            }
                        }
                    } else {
                        match tokio::time::timeout(
                            WIRE_REQUEST_TIMEOUT,
                            dispatch_scoped(&kernel, call, None),
                        )
                        .await
                        {
                            Ok(reply) => reply,
                            Err(_) => SyscallReply::Error {
                                message: "syscall timed out".into(),
                            },
                        }
                    }
                }
                Err(e) => SyscallReply::Error {
                    message: format!("bad request: {e}"),
                },
            };
            let reply = reply.into_public_wire(negotiated_version);
            if let Err(error) = write_bounded_json(&mut write, &reply, MAX_WIRE_FRAME_BYTES).await {
                if error.kind() != std::io::ErrorKind::InvalidData {
                    return Err(error);
                }
                let fallback = SyscallReply::Error {
                    message: "response exceeds the wire frame limit".into(),
                }
                .into_public_wire(negotiated_version);
                write_bounded_json(&mut write, &fallback, MAX_WIRE_FRAME_BYTES).await?;
            }
        }
        write.shutdown().await
    }
}

/// A thin client for the syscall server (used by the Rust SDK and round-trip
/// tests). The wire format is plain JSON, so any client could speak it. The IO
/// halves are boxed so one client type works over both TCP and Unix sockets.
pub struct SyscallClient {
    reader: BufReader<Box<dyn AsyncRead + Unpin + Send>>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    tls_peer_certificate_fingerprint: Option<String>,
}

impl SyscallClient {
    /// Connect over TCP.
    pub async fn connect(addr: impl ToSocketAddrs) -> std::io::Result<Self> {
        let stream = tokio::time::timeout(WIRE_HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "wire connect timed out")
            })??;
        let (read, writer) = stream.into_split();
        Ok(Self::from_halves(Box::new(read), Box::new(writer)))
    }

    /// Connect over a Unix-domain socket.
    #[cfg(unix)]
    pub async fn connect_unix(path: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        let stream = tokio::time::timeout(
            WIRE_HANDSHAKE_TIMEOUT,
            tokio::net::UnixStream::connect(path),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "wire connect timed out")
        })??;
        let (read, writer) = stream.into_split();
        Ok(Self::from_halves(Box::new(read), Box::new(writer)))
    }

    /// Connect over TLS: open a TCP connection to `addr`, perform the rustls
    /// client handshake (verifying the server certificate against `config`'s
    /// root store and matching `server_name`), then speak the same JSON
    /// protocol over the encrypted stream. The TLS stream's split halves are
    /// boxed into the existing transport-agnostic client, so every typed call
    /// works unchanged over TLS.
    ///
    /// `server_name` is the DNS name presented for certificate verification
    /// (e.g. `"localhost"`); it must match a SAN in the server's certificate.
    pub async fn connect_tls(
        addr: impl ToSocketAddrs,
        server_name: impl Into<String>,
        config: rustls::ClientConfig,
    ) -> std::io::Result<Self> {
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = server_name.into();
        let dns = rustls::pki_types::ServerName::try_from(name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let tcp = tokio::time::timeout(WIRE_HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "wire connect timed out")
            })??;
        let tls = tokio::time::timeout(WIRE_HANDSHAKE_TIMEOUT, connector.connect(dns, tcp))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timed out")
            })??;
        let peer_certificate = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "TLS peer did not present a certificate",
                )
            })?;
        let fingerprint = ring::digest::digest(&ring::digest::SHA256, peer_certificate.as_ref())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let (read, write) = tokio::io::split(tls);
        let mut client = Self::from_halves(Box::new(read), Box::new(write));
        client.tls_peer_certificate_fingerprint = Some(fingerprint);
        Ok(client)
    }

    fn from_halves(
        read: Box<dyn AsyncRead + Unpin + Send>,
        writer: Box<dyn AsyncWrite + Unpin + Send>,
    ) -> Self {
        Self {
            reader: BufReader::new(read),
            writer,
            tls_peer_certificate_fingerprint: None,
        }
    }

    /// SHA-256 of the verified TLS peer's leaf certificate DER, when this
    /// client was connected over TLS. Plaintext and Unix transports return
    /// `None`.
    pub fn tls_peer_certificate_fingerprint(&self) -> Option<&str> {
        self.tls_peer_certificate_fingerprint.as_deref()
    }

    /// Authenticate the connection with the server's shared secret. Convenience
    /// wrapper over [`Syscall::Authenticate`].
    pub async fn authenticate(
        &mut self,
        token: impl Into<String>,
    ) -> std::io::Result<SyscallReply> {
        self.call(Syscall::Authenticate {
            token: token.into(),
        })
        .await
    }

    /// Send the protocol-v2 application-level keepalive probe.
    pub async fn ping(&mut self) -> std::io::Result<SyscallReply> {
        self.call(Syscall::Ping).await
    }

    /// Send one syscall frame without reading a reply. Streaming clients use
    /// this once and then call [`read_reply`](Self::read_reply) until a terminal
    /// stream frame arrives.
    pub async fn send(&mut self, call: &Syscall) -> std::io::Result<()> {
        write_bounded_json(&mut self.writer, &call, MAX_WIRE_FRAME_BYTES).await?;
        Ok(())
    }

    /// Read one bounded reply frame. The timeout is per frame, so a live stream
    /// can outlast one ordinary request while still bounding silent peers.
    pub async fn read_reply(&mut self) -> std::io::Result<SyscallReply> {
        let line = match tokio::time::timeout(
            WIRE_REQUEST_TIMEOUT,
            read_bounded_line(&mut self.reader, MAX_WIRE_FRAME_BYTES),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => {
                let _ = self.writer.shutdown().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "wire request timed out; connection closed",
                ));
            }
        }
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "server closed"))?;
        serde_json::from_str(&line).map_err(std::io::Error::other)
    }

    /// Send one syscall and await its reply.
    pub async fn call(&mut self, call: Syscall) -> std::io::Result<SyscallReply> {
        self.send(&call).await?;
        self.read_reply().await
    }

    /// Gracefully close an idle connection by half-closing client output and
    /// requiring the server to answer with EOF within the public close bound.
    ///
    /// Every ordinary reply or terminal stream frame must be consumed first.
    pub async fn close(mut self) -> std::io::Result<()> {
        graceful_close_framed(
            &mut self.reader,
            &mut self.writer,
            MAX_WIRE_FRAME_BYTES,
            WIRE_GRACEFUL_CLOSE_TIMEOUT,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SlowHealthProvider {
        id: crate::ProviderId,
    }

    #[async_trait::async_trait]
    impl crate::connector::LlmProviderAdapter for SlowHealthProvider {
        fn id(&self) -> &crate::ProviderId {
            &self.id
        }

        fn name(&self) -> &str {
            "slow-health"
        }

        fn provider_type(&self) -> crate::connector::ProviderType {
            crate::connector::ProviderType::Cloud
        }

        async fn is_available(&self) -> bool {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            true
        }

        async fn create_session(
            &self,
        ) -> Result<Box<dyn crate::connector::LlmSession>, crate::ConnectorError> {
            Err(crate::ConnectorError::ProviderUnavailable(self.id.clone()))
        }

        fn translate_to_provider(
            &self,
            message: &crate::connector::StandardMessage,
        ) -> serde_json::Value {
            serde_json::json!({"role": message.role, "content": message.content})
        }

        fn translate_from_provider(
            &self,
            value: &serde_json::Value,
        ) -> Option<crate::connector::StandardMessage> {
            Some(crate::connector::StandardMessage::user(
                value.get("content")?.as_str()?.to_string(),
            ))
        }
    }

    #[test]
    fn wire_wait_agent_timeout_is_bounded() {
        assert_eq!(
            wire_wait_agent_timeout(u64::MAX),
            std::time::Duration::from_millis(MAX_WIRE_WAIT_AGENT_TIMEOUT_MS)
        );
        assert_eq!(
            wire_wait_agent_timeout(17),
            std::time::Duration::from_millis(17)
        );
    }

    #[test]
    fn quorum_destination_verification_accepts_only_exact_active_revision() {
        let now = chrono::Utc::now();
        let cluster_id = uuid::Uuid::new_v4().to_string();
        let agent_id = uuid::Uuid::new_v4().to_string();
        let owner_node_id = uuid::Uuid::new_v4().to_string();
        let proof_expires_at = now + chrono::Duration::seconds(60);
        let ownership = crate::cluster_control::ClusterAgentOwnership {
            agent_id: agent_id.clone(),
            owner_node_id: owner_node_id.clone(),
            authority_term: 7,
            fencing_token: 11,
            generation: 13,
            state: crate::cluster_control::ClusterOwnershipState::Active,
            lease_expires_at: proof_expires_at,
            updated_at: now,
            reason: "destination verification regression".into(),
        };
        let mut view = crate::cluster_consensus::ReplicatedAuthorityView {
            genesis: crate::cluster_consensus::AuthorityGenesis {
                cluster_id: cluster_id.clone(),
                members: Vec::new(),
            },
            membership: crate::cluster_control::ClusterMembershipSnapshot {
                cluster_id: cluster_id.clone(),
                generation: 1,
                authority_time: Some(now),
                tls_trust_generation: 0,
                certificate_rollouts: Vec::new(),
                members: Vec::new(),
            },
            membership_audit: Vec::new(),
            certificate_rollout_audit: Vec::new(),
            ownerships: vec![ownership],
            ownership_audit: Vec::new(),
            logical_time: now,
        };
        verify_quorum_destination_authority_view(
            &view,
            &agent_id,
            &cluster_id,
            &owner_node_id,
            7,
            13,
            11,
            proof_expires_at,
        )
        .expect("exact active quorum ownership revision");

        assert_eq!(
            verify_quorum_destination_authority_view(
                &view,
                &uuid::Uuid::new_v4().to_string(),
                &cluster_id,
                &owner_node_id,
                7,
                13,
                11,
                proof_expires_at,
            )
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(verify_quorum_destination_authority_view(
            &view,
            &agent_id,
            &cluster_id,
            &owner_node_id,
            7,
            12,
            11,
            proof_expires_at,
        )
        .is_err());
        assert!(verify_quorum_destination_authority_view(
            &view,
            &agent_id,
            &uuid::Uuid::new_v4().to_string(),
            &owner_node_id,
            7,
            13,
            11,
            proof_expires_at,
        )
        .is_err());

        view.ownerships[0].state = crate::cluster_control::ClusterOwnershipState::Released;
        assert!(verify_quorum_destination_authority_view(
            &view,
            &agent_id,
            &cluster_id,
            &owner_node_id,
            7,
            13,
            11,
            proof_expires_at,
        )
        .is_err());
        view.ownerships[0].state = crate::cluster_control::ClusterOwnershipState::Active;
        view.logical_time = proof_expires_at;
        assert!(verify_quorum_destination_authority_view(
            &view,
            &agent_id,
            &cluster_id,
            &owner_node_id,
            7,
            13,
            11,
            proof_expires_at,
        )
        .is_err());
    }

    #[test]
    fn unavailable_quota_storage_is_not_misclassified_as_quota_exhaustion() {
        assert_eq!(
            WireErrorCode::classify(
                "durable provider rate-limit accounting is unavailable: database is locked"
            ),
            (WireErrorCode::Unavailable, true)
        );
        assert_eq!(
            WireErrorCode::classify("cgroup enforcement unavailable: missing parent"),
            (WireErrorCode::Unavailable, true)
        );
        assert_eq!(
            WireErrorCode::classify("cgroup token quota exceeded"),
            (WireErrorCode::QuotaExceeded, true)
        );
    }

    #[test]
    fn replicated_authority_errors_have_stable_retry_semantics() {
        assert_eq!(
            WireErrorCode::classify(
                "replicated authority conflict: authority operation_id is already committed with a different command"
            ),
            (WireErrorCode::Conflict, false)
        );
        assert_eq!(
            WireErrorCode::classify(
                "replicated authority unavailable: authority idempotency receipt capacity is exhausted"
            ),
            (WireErrorCode::Unavailable, true)
        );
        let SyscallReply::Error { message } = authority_io_error(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "no elected leader",
        )) else {
            panic!("authority I/O failures must use the ordinary error boundary");
        };
        assert_eq!(
            WireErrorCode::classify(&message),
            (WireErrorCode::Unavailable, true)
        );
        let SyscallReply::Error { message } = authority_io_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "barrier mismatch",
        )) else {
            panic!("authority invariant failures must use the ordinary error boundary");
        };
        assert_eq!(
            WireErrorCode::classify(&message),
            (WireErrorCode::Internal, false)
        );

        let log_id = openraft::LogId::new(openraft::CommittedLeaderId::new(1_u64, 1_u64), 1_u64);
        for (reason, expected_category) in [
            (
                AuthorityRejection::InvalidCommand,
                "invalid replicated authority command",
            ),
            (
                AuthorityRejection::Conflict,
                "replicated authority conflict",
            ),
            (
                AuthorityRejection::CapacityReached,
                "replicated authority unavailable",
            ),
        ] {
            let SyscallReply::Error { message } =
                authority_command_error(AuthorityResponse::Rejected {
                    operation_id: uuid::Uuid::new_v4().to_string(),
                    sequence: 2,
                    log_id,
                    reason,
                    message: "regression".into(),
                })
            else {
                panic!("authority rejection must use the ordinary error boundary");
            };
            assert_eq!(message, format!("{expected_category}: regression"));
        }
        let SyscallReply::Error { message } =
            authority_command_error(AuthorityResponse::MetadataApplied {
                sequence: 3,
                log_id,
            })
        else {
            panic!("unexpected authority responses must use the ordinary error boundary");
        };
        assert!(message.starts_with("replicated authority returned an unexpected response:"));
    }

    #[test]
    fn durable_storage_pressure_has_stable_retryable_wire_categories() {
        assert_eq!(
            WireErrorCode::classify("storage put failed: storage error: database or disk is full"),
            (WireErrorCode::Unavailable, true)
        );
        assert_eq!(
            WireErrorCode::classify("storage put failed: storage error: database is locked"),
            (WireErrorCode::Conflict, true)
        );
        assert_eq!(
            WireErrorCode::classify("storage put failed: storage error: database table is locked"),
            (WireErrorCode::Conflict, true)
        );
    }

    #[tokio::test]
    async fn dispatch_records_bounded_request_outcomes() {
        let kernel = AgentKernelImpl::new().expect("kernel new");

        assert!(matches!(
            dispatch(&kernel, Syscall::Ping).await,
            SyscallReply::Pong
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::PauseAgent {
                    agent_id: "not-a-uuid".into(),
                },
            )
            .await,
            SyscallReply::Error { .. }
        ));

        let snapshot = kernel.request_telemetry.snapshot();
        assert_eq!(snapshot.in_flight, 0);
        assert_eq!(
            snapshot
                .samples
                .iter()
                .find(|sample| sample.subsystem == "protocol" && sample.outcome == "success")
                .unwrap()
                .requests,
            1
        );
        assert_eq!(
            snapshot
                .samples
                .iter()
                .find(|sample| sample.subsystem == "agent" && sample.outcome == "rejected")
                .unwrap()
                .requests,
            1
        );
        assert!(snapshot.samples.iter().all(|sample| {
            crate::telemetry::RequestSubsystem::ALL
                .iter()
                .any(|subsystem| subsystem.as_str() == sample.subsystem)
                && crate::telemetry::RequestOutcome::ALL
                    .iter()
                    .any(|outcome| outcome.as_str() == sample.outcome)
        }));
    }

    #[tokio::test]
    async fn raw_syscall_hides_foreign_tool_like_a_missing_tool() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let config = |name: &str| AgentConfig {
            name: name.into(),
            task: "tool visibility probe".into(),
            llm_provider: "stub".into(),
            permission_profile: "standard".into(),
            priority: Priority::default(),
            sandbox_config: None,
        };
        let _owner = kernel
            .create_agent_in_namespace(config("owner"), "private-tools")
            .await
            .unwrap();
        let caller = kernel
            .create_agent_in_namespace(config("caller"), "other-tools")
            .await
            .unwrap();
        kernel
            .register_group_tool(
                "private-tools",
                crate::tools::ToolBinding {
                    name: "private_notes".into(),
                    description: "Read private notes".into(),
                    parameters_schema: serde_json::json!({
                        "type": "object",
                        "properties": {"path": {"type": "string"}},
                        "required": ["path"]
                    }),
                    resource_type: crate::resources::ResourceType::Filesystem,
                    operation: "read".into(),
                    security: crate::tools::ToolSecurity::argument(
                        crate::tools::SecurityAction::Read,
                        "path",
                    ),
                },
            )
            .unwrap();

        let foreign = dispatch(
            &kernel,
            Syscall::CallTool {
                agent_id: caller.id.to_string(),
                tool: "private_notes".into(),
                args: serde_json::json!({"path": "/tmp/private"}),
            },
        )
        .await
        .into_public_wire(PROTOCOL_VERSION);
        let missing = dispatch(
            &kernel,
            Syscall::CallTool {
                agent_id: caller.id.to_string(),
                tool: "definitely_missing_tool".into(),
                args: serde_json::json!({}),
            },
        )
        .await
        .into_public_wire(PROTOCOL_VERSION);

        match (foreign, missing) {
            (
                SyscallReply::TypedError {
                    code: foreign_code,
                    message: foreign_message,
                    ..
                },
                SyscallReply::TypedError {
                    code: missing_code,
                    message: missing_message,
                    ..
                },
            ) => {
                assert_eq!(foreign_code, missing_code);
                assert_eq!(foreign_code, WireErrorCode::NotFound);
                assert_eq!(foreign_message, missing_message);
                assert!(
                    !foreign_message.contains("private_notes")
                        && !foreign_message.contains("definitely_missing_tool")
                        && !foreign_message.contains("ns="),
                    "syscall error reflected foreign catalog data: {foreign_message}"
                );
            }
            replies => panic!("expected matching typed tool errors, got {replies:?}"),
        }
    }

    #[test]
    fn every_rate_limit_error_has_a_stable_public_wire_classification() {
        use crate::rate_limit::RateLimitError;

        let cases = [
            (
                RateLimitError::RequestExceedsTpm {
                    requested: 101,
                    limit: 100,
                },
                (WireErrorCode::QuotaExceeded, false),
            ),
            (
                RateLimitError::RequestExceedsCgroupTpm {
                    scope_id: "/tenant/t/profile/p/agent/a".into(),
                    requested: 101,
                    limit: 100,
                },
                (WireErrorCode::QuotaExceeded, false),
            ),
            (
                RateLimitError::QuotaExhausted {
                    scope_kind: "cgroup".into(),
                    scope_id: "/tenant/t/profile/p/agent/a".into(),
                    dimension: "tokens".into(),
                    used: 100,
                    requested: 1,
                    limit: 100,
                    retry_at_unix_ms: 60_000,
                },
                (WireErrorCode::QuotaExceeded, true),
            ),
            (RateLimitError::Cancelled, (WireErrorCode::Cancelled, false)),
            (
                RateLimitError::CgroupMembershipChanged,
                (WireErrorCode::Conflict, true),
            ),
            (
                RateLimitError::ConcurrencyClosed,
                (WireErrorCode::Unavailable, true),
            ),
            (
                RateLimitError::StorageUnavailable("database is locked".into()),
                (WireErrorCode::Unavailable, true),
            ),
            (RateLimitError::NotInvoked, (WireErrorCode::Internal, false)),
            (
                RateLimitError::AlreadyInvoked,
                (WireErrorCode::Internal, false),
            ),
        ];

        for (error, expected) in cases {
            let message = crate::KernelError::RateLimit(error.clone()).to_string();
            assert_eq!(
                WireErrorCode::classify(&message),
                expected,
                "{error:?} produced {message:?}"
            );
        }
    }

    #[test]
    fn primary_tool_policy_rejection_is_permanent_on_the_wire() {
        let error = crate::ConnectorError::ToolIncompatiblePrimary(crate::ProviderErrorContext {
            provider: "fixture".into(),
            message: "operator rejects degraded tools".into(),
            request_id: None,
        });
        assert!(!crate::connector::is_transient(&error));
        assert_eq!(
            WireErrorCode::classify(&crate::KernelError::Connector(error).to_string()),
            (WireErrorCode::Provider, false)
        );
    }

    #[test]
    fn partial_provider_stream_is_terminal_on_the_public_wire() {
        let message = crate::KernelError::Connector(crate::ConnectorError::PartialStream(
            "provider failed after publishing output".into(),
        ))
        .to_string();
        assert_eq!(
            WireErrorCode::classify(&message),
            (WireErrorCode::Provider, false)
        );
    }

    #[tokio::test]
    async fn v1_error_fixture_and_v2_typed_error_are_both_served() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());

        let mut v1 = SyscallClient::connect(addr).await.unwrap();
        assert!(matches!(
            v1.call(Syscall::Hello {
                protocol_version: 1
            })
            .await
            .unwrap(),
            SyscallReply::Hello { .. }
        ));
        assert!(matches!(
            v1.call(Syscall::GetAgentStatus {
                agent_id: "not-a-uuid".into()
            })
            .await
            .unwrap(),
            SyscallReply::Error { .. }
        ));
        for call in [
            Syscall::SendMessageStream {
                request_id: "v1-stream".into(),
                agent_id: "not-a-uuid".into(),
                message: "must not start".into(),
            },
            Syscall::CancelRequest {
                request_id: "v1-stream".into(),
                agent_id: "not-a-uuid".into(),
            },
            Syscall::CreateAgent {
                agent_id: Some(uuid::Uuid::new_v4().to_string()),
                ownership_proof: None,
                name: "v1-exact-id".into(),
                task: "must not start".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            },
            Syscall::ListClusterAgentOwnerships {
                after_agent_id: None,
                limit: 10,
            },
            Syscall::Ping,
        ] {
            match v1.call(call).await.unwrap() {
                SyscallReply::Error { message } => {
                    assert!(
                        message.contains("incompatible wire-protocol") && message.contains("v2"),
                        "{message}"
                    );
                }
                other => panic!("expected v1 feature-version error, got {other:?}"),
            }
        }

        let mut v2 = SyscallClient::connect(addr).await.unwrap();
        assert!(matches!(
            v2.call(Syscall::Hello {
                protocol_version: 2
            })
            .await
            .unwrap(),
            SyscallReply::Hello { .. }
        ));
        assert!(matches!(
            v2.call(Syscall::GetAgentStatus {
                agent_id: "not-a-uuid".into()
            })
            .await
            .unwrap(),
            SyscallReply::TypedError {
                code: WireErrorCode::InvalidArgument,
                retryable: false,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn roundtrip_create_list_and_gate_stats() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel.clone(), "127.0.0.1:0")
            .await
            .expect("bind");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());

        let mut client = SyscallClient::connect(addr).await.expect("connect");

        // create_agent over the wire → real kernel create_agent_full.
        let reply = client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "alpha".into(),
                task: "demo".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            })
            .await
            .unwrap();
        let id = match reply {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };

        // list_agents reflects it.
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Agents { agents } => {
                assert!(
                    agents.iter().any(|a| a.id == id && a.name == "alpha"),
                    "created agent should appear in the list: {agents:?}"
                );
            }
            other => panic!("expected Agents, got {other:?}"),
        }

        // gate stats round-trips (the enforcement chokepoint is reachable).
        assert!(matches!(
            client.call(Syscall::GateStats).await.unwrap(),
            SyscallReply::GateStats { .. }
        ));
    }

    #[tokio::test]
    async fn enforcement_applies_over_the_wire() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // A read-only agent lacks CAP_FILE_WRITE.
        let id = match client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "ro".into(),
                task: "t".into(),
                provider: "stub".into(),
                profile: "read-only".into(),
                priority: 3,
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };

        // write_file is gate-denied — and that denial is delivered over the wire.
        match client
            .call(Syscall::CallTool {
                agent_id: id,
                tool: "write_file".into(),
                args: serde_json::json!({"path": "/tmp/x", "content": "y"}),
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => assert!(
                message.contains("denied by kernel"),
                "expected a kernel denial, got: {message}"
            ),
            other => panic!("expected Error denial, got {other:?}"),
        }

        // The gate's counters reflect the denial happening on the syscall path.
        match client.call(Syscall::GateStats).await.unwrap() {
            SyscallReply::GateStats {
                denied_capability, ..
            } => assert!(
                denied_capability >= 1,
                "gate should have denied a capability"
            ),
            other => panic!("expected GateStats, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn agent_info_reports_enforcement_state_over_the_wire() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // A read-only agent: no CAP_FILE_WRITE.
        let id = match client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "introspect".into(),
                task: "t".into(),
                provider: "stub".into(),
                profile: "read-only".into(),
                priority: 3,
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };

        // AgentInfo reports the gate's view of the agent's capabilities.
        match client
            .call(Syscall::AgentInfo {
                agent_id: id.clone(),
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentInfo {
                pid, capabilities, ..
            } => {
                assert!(pid >= 1, "agent should have a real PID");
                assert!(
                    !capabilities.contains(&"CAP_FILE_WRITE".to_string()),
                    "read-only agent must not be granted CAP_FILE_WRITE: {capabilities:?}"
                );
            }
            other => panic!("expected AgentInfo, got {other:?}"),
        }

        // An unknown agent id yields an Error, not a panic / disconnect.
        match client
            .call(Syscall::AgentInfo {
                agent_id: uuid::Uuid::new_v4().to_string(),
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => {
                assert!(message.contains("unknown agent"), "got: {message}")
            }
            other => panic!("expected Error for unknown agent, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bad_request_yields_error_not_disconnect() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());

        // Send a malformed line directly, then a valid one — the connection
        // must survive the bad request and still answer the good one.
        let (read, mut write) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut lines = BufReader::new(read).lines();
        write.write_all(b"{not json}\n").await.unwrap();
        write.flush().await.unwrap();
        let err_line = lines.next_line().await.unwrap().unwrap();
        let reply: SyscallReply = serde_json::from_str(&err_line).unwrap();
        assert!(matches!(reply, SyscallReply::Error { .. }));

        write
            .write_all(b"{\"op\":\"list_agents\"}\n")
            .await
            .unwrap();
        write.flush().await.unwrap();
        let ok_line = lines.next_line().await.unwrap().unwrap();
        assert!(matches!(
            serde_json::from_str::<SyscallReply>(&ok_line).unwrap(),
            SyscallReply::Agents { .. }
        ));
    }

    #[tokio::test]
    async fn memory_store_and_query_roundtrip() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        let id = match client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "mem".into(),
                task: "t".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };

        // Store a fact, mutate it, rebuild its embedding, query it, then delete
        // it through the public wire surface.
        let fact_id = match client
            .call(Syscall::MemoryStore {
                agent_id: id.clone(),
                content: "the deploy key lives in vault".into(),
                category: Some("instruction".into()),
                options: Default::default(),
            })
            .await
            .unwrap()
        {
            SyscallReply::MemoryStored { id } => id,
            other => panic!("expected MemoryStored, got {other:?}"),
        };
        assert!(!fact_id.is_empty());

        assert!(matches!(
            client
                .call(Syscall::MemoryUpdate {
                    agent_id: id.clone(),
                    fact_id: fact_id.clone(),
                    content: "the production deploy key lives in vault".into(),
                    options: Default::default(),
                })
                .await
                .unwrap(),
            SyscallReply::MemoryUpdated { updated: true }
        ));
        assert!(matches!(
            client
                .call(Syscall::MemoryReindex {
                    agent_id: id.clone(),
                })
                .await
                .unwrap(),
            SyscallReply::MemoryReindexed { count: 1 }
        ));

        match client
            .call(Syscall::MemoryQuery {
                agent_id: id.clone(),
                query: "deploy key".into(),
                options: Default::default(),
            })
            .await
            .unwrap()
        {
            SyscallReply::Memory { facts } => {
                assert!(
                    facts
                        .iter()
                        .any(|f| f.content.contains("deploy key") && f.category == "Instruction"),
                    "stored fact should be retrievable with its category: {facts:?}"
                );
            }
            other => panic!("expected Memory, got {other:?}"),
        }

        assert!(matches!(
            client
                .call(Syscall::MemoryDelete {
                    agent_id: id.clone(),
                    fact_id,
                    options: Default::default(),
                })
                .await
                .unwrap(),
            SyscallReply::MemoryDeleted { deleted: true }
        ));
        match client
            .call(Syscall::MemoryQuery {
                agent_id: id,
                query: "deploy key".into(),
                options: Default::default(),
            })
            .await
            .unwrap()
        {
            SyscallReply::Memory { facts } => assert!(facts.is_empty()),
            other => panic!("expected Memory, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn storage_put_get_list_delete_roundtrip() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        let id = match client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "kv".into(),
                task: "t".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };

        // Missing key → StorageValue { value: None }.
        match client
            .call(Syscall::StorageGet {
                agent_id: id.clone(),
                key: "color".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::StorageValue { value } => assert_eq!(value, None),
            other => panic!("expected StorageValue, got {other:?}"),
        }

        // Put a value.
        assert!(matches!(
            client
                .call(Syscall::StoragePut {
                    agent_id: id.clone(),
                    key: "color".into(),
                    value: "blue".into(),
                })
                .await
                .unwrap(),
            SyscallReply::StorageOk
        ));

        // Get it back.
        match client
            .call(Syscall::StorageGet {
                agent_id: id.clone(),
                key: "color".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::StorageValue { value } => assert_eq!(value.as_deref(), Some("blue")),
            other => panic!("expected StorageValue, got {other:?}"),
        }

        // List shows the key.
        match client
            .call(Syscall::StorageList {
                agent_id: id.clone(),
            })
            .await
            .unwrap()
        {
            SyscallReply::StorageKeys { keys } => assert_eq!(keys, vec!["color".to_string()]),
            other => panic!("expected StorageKeys, got {other:?}"),
        }

        // Delete it → existed: true; deleting again → false.
        match client
            .call(Syscall::StorageDelete {
                agent_id: id.clone(),
                key: "color".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::StorageDeleted { existed } => assert!(existed),
            other => panic!("expected StorageDeleted, got {other:?}"),
        }
        match client
            .call(Syscall::StorageDelete {
                agent_id: id.clone(),
                key: "color".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::StorageDeleted { existed } => assert!(!existed),
            other => panic!("expected StorageDeleted, got {other:?}"),
        }

        // An invalid agent id is an error, not a disconnect.
        match client
            .call(Syscall::StorageGet {
                agent_id: "not-a-uuid".into(),
                key: "color".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => assert!(message.contains("invalid agent id")),
            other => panic!("expected Error for bad id, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn snapshot_context_roundtrip() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // create_agent_full seeds an initial (default) context, so it is
        // snapshottable immediately.
        let id = match client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "snap".into(),
                task: "t".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };

        // Snapshot the current (token_count == 0) context.
        assert!(matches!(
            client
                .call(Syscall::SnapshotContext {
                    agent_id: id.clone(),
                    label: "start".into(),
                })
                .await
                .unwrap(),
            SyscallReply::SnapshotSaved
        ));

        // List shows the label.
        match client
            .call(Syscall::ListSnapshots {
                agent_id: id.clone(),
            })
            .await
            .unwrap()
        {
            SyscallReply::Snapshots { labels } => assert_eq!(labels, vec!["start".to_string()]),
            other => panic!("expected Snapshots, got {other:?}"),
        }

        // Restore reports the snapshot's token count (0 for the fresh context).
        match client
            .call(Syscall::RestoreSnapshot {
                agent_id: id.clone(),
                label: "start".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::SnapshotRestored { tokens } => assert_eq!(tokens, 0),
            other => panic!("expected SnapshotRestored, got {other:?}"),
        }

        // Delete → existed: true; deleting again → false.
        match client
            .call(Syscall::DeleteSnapshot {
                agent_id: id.clone(),
                label: "start".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::SnapshotDeleted { existed } => assert!(existed),
            other => panic!("expected SnapshotDeleted, got {other:?}"),
        }
        match client
            .call(Syscall::DeleteSnapshot {
                agent_id: id.clone(),
                label: "start".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::SnapshotDeleted { existed } => assert!(!existed),
            other => panic!("expected SnapshotDeleted, got {other:?}"),
        }

        // Restoring a missing snapshot is an error, not a disconnect.
        match client
            .call(Syscall::RestoreSnapshot {
                agent_id: id.clone(),
                label: "nope".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => {
                assert!(message.contains("restore snapshot failed"), "{message}")
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // An invalid agent id is an error, not a disconnect.
        match client
            .call(Syscall::SnapshotContext {
                agent_id: "not-a-uuid".into(),
                label: "x".into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => assert!(message.contains("invalid agent id")),
            other => panic!("expected Error for bad id, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn node_info_reports_agent_load() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // Fresh node: zero agents.
        let identity = match client.call(Syscall::NodeInfo).await.unwrap() {
            SyscallReply::NodeInfo {
                agent_count,
                control: Some(control),
                ..
            } => {
                assert_eq!(agent_count, 0);
                control.identity
            }
            other => panic!("expected NodeInfo, got {other:?}"),
        };
        match client
            .call(Syscall::ProveNodeIdentity {
                challenge_hex: "00".repeat(32),
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => {
                assert!(message.contains("v2 is required"), "{message}")
            }
            other => panic!("v1 connection accepted a v2 node-control operation: {other:?}"),
        };
        assert!(matches!(
            client
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION,
                })
                .await
                .unwrap(),
            SyscallReply::Hello { .. }
        ));
        match client
            .call(Syscall::ProveNodeIdentity {
                challenge_hex: "00".repeat(32),
            })
            .await
            .unwrap()
        {
            SyscallReply::NodeIdentityProof {
                node_id,
                fingerprint,
                public_key,
                signature_hex,
            } => {
                assert_eq!(node_id, identity.node_id);
                assert_eq!(fingerprint, identity.fingerprint);
                assert_eq!(public_key, identity.public_key);
                assert_eq!(signature_hex.len(), 128);
            }
            other => panic!("expected signed node identity proof, got {other:?}"),
        };

        // After creating two agents, the node reports the load.
        for n in ["a", "b"] {
            client
                .call(Syscall::CreateAgent {
                    agent_id: None,
                    ownership_proof: None,
                    name: n.into(),
                    task: "t".into(),
                    provider: "stub".into(),
                    profile: "standard".into(),
                    priority: 3,
                })
                .await
                .unwrap();
        }
        match client.call(Syscall::NodeInfo).await.unwrap() {
            SyscallReply::NodeInfo { agent_count, .. } => assert_eq!(agent_count, 2),
            other => panic!("expected NodeInfo, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn node_admission_transitions_are_fenced_audited_and_recoverable() {
        use crate::cluster_control::NodeAvailability;

        let kernel = AgentKernelImpl::new().expect("kernel new");
        let drained = match dispatch(
            &kernel,
            Syscall::SetNodeAvailability {
                availability: NodeAvailability::Draining,
                expected_generation: 0,
                reason: "rolling maintenance".into(),
            },
        )
        .await
        {
            SyscallReply::NodeControlUpdated { control } => control,
            other => panic!("expected draining transition, got {other:?}"),
        };
        assert_eq!(drained.generation, 1);
        assert_eq!(drained.availability, NodeAvailability::Draining);
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::CreateAgent {
                    agent_id: None,
                    ownership_proof: None,
                    name: "rejected".into(),
                    task: "new work".into(),
                    provider: "stub".into(),
                    profile: "standard".into(),
                    priority: 3,
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("draining")
        ));
        assert!(matches!(
            dispatch(&kernel, Syscall::ListAgents).await,
            SyscallReply::Agents { .. }
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::SetNodeAvailability {
                    availability: NodeAvailability::Active,
                    expected_generation: 0,
                    reason: "stale operator".into(),
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("revision conflict")
        ));

        let quarantined = match dispatch(
            &kernel,
            Syscall::SetNodeAvailability {
                availability: NodeAvailability::Quarantined,
                expected_generation: drained.generation,
                reason: "security response".into(),
            },
        )
        .await
        {
            SyscallReply::NodeControlUpdated { control } => control,
            other => panic!("expected quarantine transition, got {other:?}"),
        };
        assert!(matches!(
            dispatch(&kernel, Syscall::ListProviders).await,
            SyscallReply::Error { message } if message.contains("quarantined")
        ));
        assert!(matches!(
            dispatch(&kernel, Syscall::NodeInfo).await,
            SyscallReply::NodeInfo { .. }
        ));

        let restored = match dispatch(
            &kernel,
            Syscall::SetNodeAvailability {
                availability: NodeAvailability::Active,
                expected_generation: quarantined.generation,
                reason: "incident cleared".into(),
            },
        )
        .await
        {
            SyscallReply::NodeControlUpdated { control } => control,
            other => panic!("expected active transition, got {other:?}"),
        };
        assert_eq!(restored.availability, NodeAvailability::Active);
        let audit = match dispatch(&kernel, Syscall::ListNodeControlAudit { limit: 10 }).await {
            SyscallReply::NodeControlAudit { entries } => entries,
            other => panic!("expected node-control audit, got {other:?}"),
        };
        assert_eq!(audit.len(), 3, "rejected stale writes must not be audited");
        assert_eq!(audit[0].generation, restored.generation);
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::CreateAgent {
                    agent_id: None,
                    ownership_proof: None,
                    name: "accepted".into(),
                    task: "new work".into(),
                    provider: "stub".into(),
                    profile: "standard".into(),
                    priority: 3,
                },
            )
            .await,
            SyscallReply::AgentCreated { .. }
        ));
    }

    #[tokio::test]
    async fn destination_fence_rejects_unfenced_stale_and_mismatched_mutations() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let created = kernel
            .create_agent_full(AgentConfig {
                name: "destination-fenced".into(),
                task: "reject stale routes".into(),
                llm_provider: "stub".into(),
                permission_profile: "standard".into(),
                priority: Priority::default(),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let agent_id = created.id.to_string();
        let cluster_id = uuid::Uuid::new_v4().to_string();
        let owner_node_id = kernel.cluster_control.identity().node_id.clone();
        let proof_expires_at = Utc::now() + chrono::Duration::seconds(60);
        kernel
            .cluster_control
            .install_agent_mutation_fence(
                &agent_id,
                &cluster_id,
                &owner_node_id,
                2,
                7,
                3,
                proof_expires_at,
                "system",
                "destination admission",
            )
            .unwrap();

        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::PauseAgent {
                    agent_id: agent_id.clone(),
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("requires an exact")
        ));
        let fenced = |token, mutation| Syscall::FencedAgentMutation {
            agent_id: agent_id.clone(),
            proof: AgentMutationFenceProof {
                cluster_id: cluster_id.clone(),
                owner_node_id: owner_node_id.clone(),
                authority_term: 2,
                authority_generation: 7,
                fencing_token: token,
                proof_expires_at,
            },
            mutation: Box::new(mutation),
        };
        assert!(matches!(
            dispatch(
                &kernel,
                fenced(
                    2,
                    Syscall::PauseAgent {
                        agent_id: agent_id.clone(),
                    },
                ),
            )
            .await,
            SyscallReply::Error { message } if message.contains("destination ownership fence")
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                fenced(3, Syscall::ListAgents),
            )
            .await,
            SyscallReply::Error { message } if message.contains("read-only")
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::FencedAgentMutation {
                    agent_id: uuid::Uuid::new_v4().to_string(),
                    proof: AgentMutationFenceProof {
                        cluster_id: cluster_id.clone(),
                        owner_node_id: owner_node_id.clone(),
                        authority_term: 2,
                        authority_generation: 7,
                        fencing_token: 3,
                        proof_expires_at,
                    },
                    mutation: Box::new(Syscall::PauseAgent {
                        agent_id: agent_id.clone(),
                    }),
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("does not match")
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                fenced(
                    3,
                    Syscall::PauseAgent {
                        agent_id: agent_id.clone(),
                    },
                ),
            )
            .await,
            SyscallReply::AgentStatus { state, .. } if state == "Paused"
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::ResumeAgent {
                    agent_id: agent_id.clone(),
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("requires an exact")
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                fenced(
                    3,
                    Syscall::ResumeAgent {
                        agent_id: agent_id.clone(),
                    },
                ),
            )
            .await,
            SyscallReply::AgentStatus { state, .. } if state == "Running"
        ));
        kernel
            .cluster_control
            .retire_agent_mutation_fence(
                &agent_id,
                &cluster_id,
                &owner_node_id,
                2,
                7,
                3,
                proof_expires_at,
                "system",
                "destination retired",
            )
            .unwrap();
        assert!(matches!(
            dispatch(
                &kernel,
                fenced(
                    3,
                    Syscall::PauseAgent {
                        agent_id: agent_id.clone(),
                    },
                ),
            )
            .await,
            SyscallReply::Error { message } if message.contains("destination ownership fence")
        ));
    }

    #[tokio::test]
    async fn destination_fence_handoff_waits_for_verified_mutation_to_finish() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let created = kernel
            .create_agent_full(AgentConfig {
                name: "destination-handoff".into(),
                task: "serialize ownership transitions".into(),
                llm_provider: "stub".into(),
                permission_profile: "standard".into(),
                priority: Priority::default(),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let agent_id = created.id.to_string();
        let cluster_id = uuid::Uuid::new_v4().to_string();
        let owner_node_id = kernel.cluster_control.identity().node_id.clone();
        let proof_expires_at = Utc::now() + chrono::Duration::seconds(60);
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::InstallAgentMutationFence {
                    agent_id: agent_id.clone(),
                    cluster_id: cluster_id.clone(),
                    owner_node_id: owner_node_id.clone(),
                    authority_term: 2,
                    authority_generation: 7,
                    fencing_token: 3,
                    proof_expires_at,
                    reason: "destination handoff test".into(),
                },
            )
            .await,
            SyscallReply::AgentMutationFence {
                fence: Some(crate::cluster_control::AgentMutationFence {
                    fencing_token: 3,
                    ..
                })
            }
        ));
        let handoff_call = Syscall::InstallAgentMutationFence {
            agent_id: agent_id.clone(),
            cluster_id: cluster_id.clone(),
            owner_node_id: owner_node_id.clone(),
            authority_term: 3,
            authority_generation: 8,
            fencing_token: 4,
            proof_expires_at,
            reason: "destination handoff test".into(),
        };

        // Pause takes this guard after the destination fence is verified. Its
        // deliberate hold lets the test observe that the fence's shared guard
        // remains alive for the complete nested mutation.
        let operator_guard = kernel.operator_control.mutation_guard().await;
        let mutation_kernel = Arc::clone(&kernel);
        let mutation_agent_id = agent_id.clone();
        let mutation_cluster_id = cluster_id.clone();
        let mutation_owner_node_id = owner_node_id.clone();
        let mutation = tokio::spawn(async move {
            dispatch(
                &mutation_kernel,
                Syscall::FencedAgentMutation {
                    agent_id: mutation_agent_id.clone(),
                    proof: AgentMutationFenceProof {
                        cluster_id: mutation_cluster_id,
                        owner_node_id: mutation_owner_node_id,
                        authority_term: 2,
                        authority_generation: 7,
                        fencing_token: 3,
                        proof_expires_at,
                    },
                    mutation: Box::new(Syscall::PauseAgent {
                        agent_id: mutation_agent_id,
                    }),
                },
            )
            .await
        });
        let destination_barrier = kernel.agent_mutation_fence_barrier(created.id);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if destination_barrier.try_write().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("verified mutation must acquire the destination read barrier");

        let handoff_kernel = Arc::clone(&kernel);
        let mut handoff =
            tokio::spawn(async move { dispatch(&handoff_kernel, handoff_call).await });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if destination_barrier.try_read().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("handoff writer must queue behind the verified mutation");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut handoff)
                .await
                .is_err(),
            "new ownership token must wait for the verified mutation"
        );
        let erasure_kernel = Arc::clone(&kernel);
        let erasure_waiter = tokio::spawn(async move {
            let _erasure_write = erasure_kernel.erasure_barrier.write().await;
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if kernel.erasure_barrier.try_read().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("erasure writer must queue behind the admitted mutation");

        drop(operator_guard);
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(1), mutation)
                .await
                .expect("fenced mutation must not deadlock behind a queued erasure")
                .expect("mutation task"),
            SyscallReply::AgentStatus { state, .. } if state == "Paused"
        ));
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(1), handoff)
                .await
                .expect("handoff must finish after the mutation")
                .expect("handoff task"),
            SyscallReply::AgentMutationFence {
                fence: Some(crate::cluster_control::AgentMutationFence {
                    authority_generation: 8,
                    fencing_token: 4,
                    ..
                })
            }
        ));
        tokio::time::timeout(std::time::Duration::from_secs(1), erasure_waiter)
            .await
            .expect("queued erasure barrier writer must finish")
            .expect("erasure waiter task");
    }

    #[tokio::test]
    async fn queued_handoff_does_not_deadlock_exact_fenced_stream_cancellation() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let created = kernel
            .create_agent_full(AgentConfig {
                name: "destination-stream-handoff".into(),
                task: "cancel old stream while a handoff waits".into(),
                llm_provider: "stub".into(),
                permission_profile: "standard".into(),
                priority: Priority::default(),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let agent_id = created.id.to_string();
        let cluster_id = uuid::Uuid::new_v4().to_string();
        let owner_node_id = kernel.cluster_control.identity().node_id.clone();
        let proof_expires_at = Utc::now() + chrono::Duration::seconds(60);
        let old_proof = AgentMutationFenceProof {
            cluster_id: cluster_id.clone(),
            owner_node_id: owner_node_id.clone(),
            authority_term: 2,
            authority_generation: 7,
            fencing_token: 3,
            proof_expires_at,
        };
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::InstallAgentMutationFence {
                    agent_id: agent_id.clone(),
                    cluster_id: cluster_id.clone(),
                    owner_node_id: owner_node_id.clone(),
                    authority_term: 2,
                    authority_generation: 7,
                    fencing_token: 3,
                    proof_expires_at,
                    reason: "old stream owner".into(),
                },
            )
            .await,
            SyscallReply::AgentMutationFence { fence: Some(_) }
        ));

        let request_id = "handoff-cancel".to_string();
        let old_cancellation = tokio_util::sync::CancellationToken::new();
        kernel.active_requests.insert(
            (created.id, request_id.clone()),
            crate::ActiveRequestHandle {
                cancellation: old_cancellation.clone(),
                steering: crate::execution::SteeringHandle::default(),
                fence: Some(crate::ActiveRequestFence {
                    cluster_id: cluster_id.clone(),
                    owner_node_id: owner_node_id.clone(),
                    authority_term: 2,
                    authority_generation: 7,
                    fencing_token: 3,
                    proof_expires_at,
                }),
            },
        );
        let destination_barrier = kernel.agent_mutation_fence_barrier(created.id);
        let stream_guard = destination_barrier.clone().read_owned().await;

        let handoff_kernel = Arc::clone(&kernel);
        let handoff_agent_id = agent_id.clone();
        let handoff_cluster_id = cluster_id.clone();
        let handoff_owner_node_id = owner_node_id.clone();
        let handoff = tokio::spawn(async move {
            dispatch(
                &handoff_kernel,
                Syscall::InstallAgentMutationFence {
                    agent_id: handoff_agent_id,
                    cluster_id: handoff_cluster_id,
                    owner_node_id: handoff_owner_node_id,
                    authority_term: 3,
                    authority_generation: 8,
                    fencing_token: 4,
                    proof_expires_at,
                    reason: "queued stream handoff".into(),
                },
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if destination_barrier.try_read().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("handoff writer must be queued behind the stream");

        assert!(matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                dispatch(
                    &kernel,
                    Syscall::FencedAgentMutation {
                        agent_id: agent_id.clone(),
                        proof: old_proof.clone(),
                        mutation: Box::new(Syscall::CancelRequest {
                            request_id: request_id.clone(),
                            agent_id: agent_id.clone(),
                        }),
                    },
                ),
            )
            .await
            .expect("old owner cancellation must bypass the queued writer"),
            SyscallReply::RequestCancellation { accepted: true, .. }
        ));
        assert!(old_cancellation.is_cancelled());

        kernel
            .active_requests
            .remove(&(created.id, request_id.clone()));
        drop(stream_guard);
        assert!(matches!(
            tokio::time::timeout(std::time::Duration::from_secs(1), handoff)
                .await
                .expect("handoff completes after stream drain")
                .expect("handoff task"),
            SyscallReply::AgentMutationFence {
                fence: Some(crate::cluster_control::AgentMutationFence {
                    authority_generation: 8,
                    fencing_token: 4,
                    ..
                })
            }
        ));

        let new_cancellation = tokio_util::sync::CancellationToken::new();
        kernel.active_requests.insert(
            (created.id, request_id.clone()),
            crate::ActiveRequestHandle {
                cancellation: new_cancellation.clone(),
                steering: crate::execution::SteeringHandle::default(),
                fence: Some(crate::ActiveRequestFence {
                    cluster_id,
                    owner_node_id,
                    authority_term: 3,
                    authority_generation: 8,
                    fencing_token: 4,
                    proof_expires_at,
                }),
            },
        );
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::FencedAgentMutation {
                    agent_id,
                    proof: old_proof,
                    mutation: Box::new(Syscall::CancelRequest {
                        request_id,
                        agent_id: created.id.to_string(),
                    }),
                },
            )
            .await,
            SyscallReply::Error { .. }
        ));
        assert!(
            !new_cancellation.is_cancelled(),
            "a delayed old cancellation must not signal a later request-id reuse"
        );
    }

    #[tokio::test]
    async fn destination_fence_install_waits_for_admitted_unfenced_mutation() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let created = kernel
            .create_agent_full(AgentConfig {
                name: "destination-first-install".into(),
                task: "serialize initial destination admission".into(),
                llm_provider: "stub".into(),
                permission_profile: "standard".into(),
                priority: Priority::default(),
                sandbox_config: None,
            })
            .await
            .unwrap();
        let agent_id = created.id.to_string();
        let cluster_id = uuid::Uuid::new_v4().to_string();
        let owner_node_id = kernel.cluster_control.identity().node_id.clone();
        let proof_expires_at = Utc::now() + chrono::Duration::seconds(60);
        let install_call = Syscall::InstallAgentMutationFence {
            agent_id: agent_id.clone(),
            cluster_id,
            owner_node_id,
            authority_term: 1,
            authority_generation: 1,
            fencing_token: 1,
            proof_expires_at,
            reason: "initial destination admission".into(),
        };

        let operator_guard = kernel.operator_control.mutation_guard().await;
        let mutation_kernel = Arc::clone(&kernel);
        let mutation_agent_id = agent_id.clone();
        let mutation = tokio::spawn(async move {
            dispatch(
                &mutation_kernel,
                Syscall::PauseAgent {
                    agent_id: mutation_agent_id,
                },
            )
            .await
        });
        let destination_barrier = kernel.agent_mutation_fence_barrier(created.id);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if destination_barrier.try_write().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("admitted mutation must acquire the destination read barrier");

        let install_kernel = Arc::clone(&kernel);
        let mut install =
            tokio::spawn(async move { dispatch(&install_kernel, install_call).await });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if destination_barrier.try_read().is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("initial fence writer must queue behind the admitted mutation");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut install)
                .await
                .is_err(),
            "initial destination fence must wait for an admitted mutation"
        );

        drop(operator_guard);
        assert!(matches!(
            mutation.await.expect("mutation task"),
            SyscallReply::AgentStatus { state, .. } if state == "Paused"
        ));
        assert!(matches!(
            install.await.expect("install task"),
            SyscallReply::AgentMutationFence {
                fence: Some(crate::cluster_control::AgentMutationFence {
                    fencing_token: 1,
                    ..
                })
            }
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::ResumeAgent {
                    agent_id: agent_id.clone(),
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("requires an exact")
        ));
    }

    #[tokio::test]
    async fn hello_negotiates_compatible_version() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        match client
            .call(Syscall::Hello {
                protocol_version: PROTOCOL_VERSION,
            })
            .await
            .unwrap()
        {
            SyscallReply::Hello {
                protocol_version,
                min_protocol_version,
                server_version,
                features,
            } => {
                assert_eq!(protocol_version, PROTOCOL_VERSION);
                assert_eq!(min_protocol_version, MIN_PROTOCOL_VERSION);
                assert_eq!(server_version, env!("CARGO_PKG_VERSION"));
                assert!(features.contains(&"typed_errors".to_string()));
            }
            other => panic!("expected Hello, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ping_resets_idle_deadline_without_granting_auth_and_close_confirms_eof() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0")
            .await
            .unwrap()
            .with_auth_token("secret")
            .with_idle_timeout(std::time::Duration::from_millis(500));
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        assert!(matches!(
            client
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION,
                })
                .await
                .unwrap(),
            SyscallReply::Hello { .. }
        ));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(matches!(client.ping().await.unwrap(), SyscallReply::Pong));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(matches!(client.ping().await.unwrap(), SyscallReply::Pong));

        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::TypedError { message, .. } => {
                assert_eq!(message, "authentication required");
            }
            other => panic!("ping must not authenticate the connection: {other:?}"),
        }
        assert!(matches!(
            client.authenticate("secret").await.unwrap(),
            SyscallReply::Authenticated
        ));
        client.close().await.unwrap();
    }

    #[tokio::test]
    async fn idle_deadline_closes_quiet_connection_without_stopping_listener() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0")
            .await
            .unwrap()
            .with_idle_timeout(std::time::Duration::from_millis(75));
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut stale = SyscallClient::connect(addr).await.unwrap();
        assert!(matches!(
            stale
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION,
                })
                .await
                .unwrap(),
            SyscallReply::Hello { .. }
        ));
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        stale.ping().await.expect_err("idle connection must close");

        let mut fresh = SyscallClient::connect(addr).await.unwrap();
        assert!(matches!(
            fresh
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION,
                })
                .await
                .unwrap(),
            SyscallReply::Hello { .. }
        ));
        fresh.close().await.unwrap();
    }

    #[tokio::test]
    async fn stopping_the_listener_reclaims_live_connections_and_the_store() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("listener-lifetime.db");
        let kernel = Arc::new(AgentKernelImpl::with_db_path(&path).unwrap());
        let context = Arc::downgrade(&kernel.context_manager);
        let server = SyscallServer::bind(kernel.clone(), "127.0.0.1:0")
            .await
            .unwrap();
        let address = server.local_addr().unwrap();
        let metrics = server.connection_metrics();
        let task = tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(address).await.unwrap();
        assert!(matches!(
            client
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION
                })
                .await
                .unwrap(),
            SyscallReply::Hello { .. }
        ));
        assert_eq!(metrics.snapshot().active, 1);
        drop(kernel);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while context.strong_count() != 0 || metrics.snapshot().active != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("aborted server must reclaim handlers without waiting for client EOF");
        assert!(client.ping().await.is_err());
        let reopened = AgentKernelImpl::with_db_path(&path).unwrap();
        drop(reopened);
        root.close().unwrap();
    }

    #[tokio::test]
    async fn slow_clients_are_bounded_reported_and_reaped_for_recovery() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0")
            .await
            .unwrap()
            .with_connection_limit(2)
            .with_idle_timeout(std::time::Duration::from_millis(250));
        let addr = server.local_addr().unwrap();
        let metrics = server.connection_metrics();
        let task = tokio::spawn(server.serve());

        let mut slow_a = SyscallClient::connect(addr).await.unwrap();
        let mut slow_b = SyscallClient::connect(addr).await.unwrap();
        for client in [&mut slow_a, &mut slow_b] {
            assert!(matches!(
                client
                    .call(Syscall::Hello {
                        protocol_version: PROTOCOL_VERSION,
                    })
                    .await
                    .unwrap(),
                SyscallReply::Hello { .. }
            ));
        }
        let saturated = metrics.snapshot();
        assert_eq!(saturated.capacity, 2);
        assert_eq!(saturated.active, 2);
        assert_eq!(saturated.peak_active, 2);

        let mut excess = SyscallClient::connect(addr)
            .await
            .expect("the TCP handshake may complete before admission rejection");
        assert!(
            excess
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION,
                })
                .await
                .is_err(),
            "excess connection must be closed before protocol admission"
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let snapshot = metrics.snapshot();
                if snapshot.rejected_total >= 1
                    && snapshot.idle_timeouts_total >= 2
                    && snapshot.active == 0
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("slow peers must be reaped within the qualification bound");

        let mut recovered = SyscallClient::connect(addr).await.unwrap();
        assert!(matches!(
            recovered
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION,
                })
                .await
                .unwrap(),
            SyscallReply::Hello { .. }
        ));
        recovered.close().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while metrics.snapshot().active != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("graceful close must release the connection permit");
        let recovered = metrics.snapshot();
        assert_eq!(recovered.peak_active, 2);
        assert!(recovered.rejected_total >= 1);
        assert!(recovered.idle_timeouts_total >= 2);
        assert_eq!(recovered.active, 0);
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn hello_rejects_incompatible_version_with_clear_error() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // A future protocol version the server doesn't understand: clear error,
        // not a dropped connection or silent acceptance.
        match client
            .call(Syscall::Hello {
                protocol_version: PROTOCOL_VERSION + 99,
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => {
                assert!(
                    message.contains("incompatible wire-protocol version"),
                    "{message}"
                );
            }
            other => panic!("expected Error, got {other:?}"),
        }

        // The connection survives the rejection: a follow-up syscall still works.
        match client.call(Syscall::NodeInfo).await.unwrap() {
            SyscallReply::NodeInfo { .. } => {}
            other => panic!("expected NodeInfo after rejected Hello, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn protocol_description_is_available_before_authentication() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0")
            .await
            .unwrap()
            .with_auth_token("secret");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());

        let mut client = SyscallClient::connect(addr).await.unwrap();
        assert!(matches!(
            client
                .call(Syscall::Hello {
                    protocol_version: PROTOCOL_VERSION,
                })
                .await
                .unwrap(),
            SyscallReply::Hello { .. }
        ));
        let description = match client.call(Syscall::DescribeProtocol).await.unwrap() {
            SyscallReply::ProtocolDescription { description } => description,
            other => panic!("expected protocol description, got {other:?}"),
        };
        assert!(description.features.contains(&"typed_errors".to_string()));
        assert_eq!(description.transport.max_frame_bytes, MAX_WIRE_FRAME_BYTES);
        assert!(matches!(
            client.call(Syscall::ListAgents).await.unwrap(),
            SyscallReply::TypedError {
                code: WireErrorCode::AuthenticationRequired,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn hello_is_allowed_before_authentication() {
        // With a shared-secret token set, every syscall except Authenticate is
        // rejected until authed — except Hello, which must work pre-auth so a
        // client can check compatibility before presenting credentials.
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0")
            .await
            .unwrap()
            .with_auth_token("sekret");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // Hello before auth: negotiates fine.
        match client
            .call(Syscall::Hello {
                protocol_version: PROTOCOL_VERSION,
            })
            .await
            .unwrap()
        {
            SyscallReply::Hello { .. } => {}
            other => panic!("expected Hello pre-auth, got {other:?}"),
        }

        // A non-Hello, non-Authenticate syscall is still gated until auth.
        match client.call(Syscall::NodeInfo).await.unwrap() {
            SyscallReply::TypedError {
                code: WireErrorCode::AuthenticationRequired,
                message,
                retryable: false,
            } => assert!(message.contains("authentication required")),
            other => panic!("expected typed auth-required error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn metrics_syscall_roundtrips_and_reflects_gate_counters() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // A read-only agent: it can read but lacks CAP_FILE_WRITE.
        let agent_id = match client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "ro".into(),
                task: "t".into(),
                provider: "stub".into(),
                profile: "read-only".into(),
                priority: 3,
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };

        // Allowed: read_file passes the gate (the broker may still error, but the
        // gate counts the allow first).
        let _ = client
            .call(Syscall::CallTool {
                agent_id: agent_id.clone(),
                tool: "read_file".into(),
                args: serde_json::json!({ "path": "/etc/hosts" }),
            })
            .await
            .unwrap();

        // Denied: write_file requires CAP_FILE_WRITE, which read-only lacks.
        match client
            .call(Syscall::CallTool {
                agent_id: agent_id.clone(),
                tool: "write_file".into(),
                args: serde_json::json!({ "path": "/tmp/x", "content": "y" }),
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => assert!(message.contains("denied by kernel")),
            other => panic!("expected denial Error, got {other:?}"),
        }

        // The Metrics syscall round-trips and the exposition reflects the gate.
        match client.call(Syscall::Metrics).await.unwrap() {
            SyscallReply::Metrics {
                prometheus,
                agent_count,
                ..
            } => {
                assert_eq!(agent_count, 1);
                assert!(prometheus.contains("# TYPE starlings_syscall_gate_total counter"));
                assert!(
                    prometheus.contains("starlings_syscall_gate_total{result=\"allowed\"} 1"),
                    "exposition:\n{prometheus}"
                );
                assert!(
                    prometheus
                        .contains("starlings_syscall_gate_total{result=\"denied_capability\"} 1"),
                    "exposition:\n{prometheus}"
                );
                assert!(prometheus.contains("starlings_agents 1"));
            }
            other => panic!("expected Metrics, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn load_package_over_the_wire() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        let manifest = r#"
name = "packaged"
task = "do packaged work"
profile = "read-only"
priority = 2
memory = ["remember this"]
"#;
        let id = match client
            .call(Syscall::LoadPackage {
                manifest_toml: manifest.into(),
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated from LoadPackage, got {other:?}"),
        };

        // The packaged agent is live and listed.
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Agents { agents } => {
                assert!(agents.iter().any(|a| a.id == id && a.name == "packaged"))
            }
            other => panic!("expected Agents, got {other:?}"),
        }

        // A malformed manifest is an error over the wire, not a disconnect.
        match client
            .call(Syscall::LoadPackage {
                manifest_toml: "name = \"x\"".into(), // missing required `task`
            })
            .await
            .unwrap()
        {
            SyscallReply::Error { message } => assert!(message.contains("invalid package")),
            other => panic!("expected Error for bad manifest, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn list_providers_roundtrips() {
        // No providers registered in the bare test kernel, but the syscall must
        // round-trip the (possibly empty) provider list rather than error.
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        assert!(matches!(
            client.call(Syscall::ListProviders).await.unwrap(),
            SyscallReply::Providers { .. }
        ));
    }

    #[tokio::test]
    async fn auth_token_gates_syscalls() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind(kernel, "127.0.0.1:0")
            .await
            .unwrap()
            .with_auth_token("s3cret");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        // Before auth, any syscall is rejected.
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Error { message } => {
                assert!(
                    message.contains("authentication required"),
                    "got: {message}"
                )
            }
            other => panic!("expected auth-required error, got {other:?}"),
        }

        // Wrong token is refused.
        match client.authenticate("wrong").await.unwrap() {
            SyscallReply::Error { message } => {
                assert!(message.contains("authentication failed"), "got: {message}")
            }
            other => panic!("expected auth-failed error, got {other:?}"),
        }

        // Correct token unlocks the connection.
        assert!(matches!(
            client.authenticate("s3cret").await.unwrap(),
            SyscallReply::Authenticated
        ));
        assert!(matches!(
            client.call(Syscall::ListAgents).await.unwrap(),
            SyscallReply::Agents { .. }
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_roundtrip() {
        let dir = std::env::temp_dir();
        // Unique-ish path without Math.random/time deps: use the pid.
        let path = dir.join(format!("starlings-syscall-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind_unix(kernel, &path).await.unwrap();
        tokio::spawn(server.serve());

        let mut client = SyscallClient::connect_unix(&path).await.unwrap();
        let reply = client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "over-unix".into(),
                task: "t".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            })
            .await
            .unwrap();
        assert!(matches!(reply, SyscallReply::AgentCreated { .. }));
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Agents { agents } => {
                assert!(agents.iter().any(|a| a.name == "over-unix"))
            }
            other => panic!("expected Agents over unix socket, got {other:?}"),
        }
        client.close().await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    /// Generate a self-signed cert for `localhost`, returning the server config
    /// and a client root store that trusts exactly that cert.
    fn self_signed_tls() -> (rustls::ServerConfig, rustls::RootCertStore) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der())
            .expect("private key der");

        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server config");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("trust self-signed cert");

        (server_config, roots)
    }

    fn mutual_tls_generation() -> (rustls::ServerConfig, rustls::ClientConfig, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
            KeyPair, KeyUsagePurpose,
        };

        let ca_key = KeyPair::generate().expect("generate CA key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("self-sign CA");

        let server_key = KeyPair::generate().expect("generate server key");
        let mut server_params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("server params");
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = server_params
            .signed_by(&server_key, &ca)
            .expect("sign server certificate");

        let client_key = KeyPair::generate().expect("generate client key");
        let mut client_params =
            CertificateParams::new(Vec::<String>::new()).expect("client params");
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params
            .signed_by(&client_key, &ca)
            .expect("sign client certificate");

        let server = server_config_from_pem_with_client_ca(
            server_cert.pem().as_bytes(),
            server_key.serialize_pem().as_bytes(),
            ca.pem().as_bytes(),
        )
        .expect("mutual TLS server config");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).expect("trust CA");
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![client_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(client_key.serialize_der())
                    .expect("client private key"),
            )
            .expect("mutual TLS client config");
        let fingerprint = ring::digest::digest(&ring::digest::SHA256, server_cert.der().as_ref())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        (server, client, fingerprint)
    }

    fn mutual_tls_client_revocation() -> (
        rustls::ServerConfig,
        rustls::ServerConfig,
        rustls::ClientConfig,
    ) {
        use rcgen::{
            date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams,
            CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose,
            RevocationReason, RevokedCertParams, SerialNumber,
        };

        let ca_key = KeyPair::generate().expect("generate CA key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
        ];
        let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("self-sign CA");

        let server_key = KeyPair::generate().expect("generate server key");
        let mut server_params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("server params");
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = server_params
            .signed_by(&server_key, &ca)
            .expect("sign server certificate");

        let client_key = KeyPair::generate().expect("generate client key");
        let client_serial = SerialNumber::from(42_u64);
        let mut client_params =
            CertificateParams::new(Vec::<String>::new()).expect("client params");
        client_params.serial_number = Some(client_serial.clone());
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params
            .signed_by(&client_key, &ca)
            .expect("sign client certificate");

        let crl = CertificateRevocationListParams {
            this_update: date_time_ymd(2026, 1, 1),
            next_update: date_time_ymd(2040, 1, 1),
            crl_number: SerialNumber::from(1_u64),
            issuing_distribution_point: None,
            revoked_certs: vec![RevokedCertParams {
                serial_number: client_serial,
                revocation_time: date_time_ymd(2026, 1, 1),
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&ca)
        .expect("sign client CRL");
        let server = server_config_from_pem_with_client_ca(
            server_cert.pem().as_bytes(),
            server_key.serialize_pem().as_bytes(),
            ca.pem().as_bytes(),
        )
        .expect("baseline mTLS server config");
        let revoked = server_config_from_pem_with_client_ca_and_crls(
            server_cert.pem().as_bytes(),
            server_key.serialize_pem().as_bytes(),
            ca.pem().as_bytes(),
            crl.pem().expect("encode CRL PEM").as_bytes(),
        )
        .expect("revoking mTLS server config");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).expect("trust CA");
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![client_cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(client_key.serialize_der())
                    .expect("client private key"),
            )
            .expect("mutual TLS client config");
        (server, revoked, client)
    }

    #[test]
    fn pem_server_config_accepts_certificate_and_private_key() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");

        server_config_from_pem(
            cert.cert.pem().as_bytes(),
            cert.signing_key.serialize_pem().as_bytes(),
        )
        .expect("PEM certificate and key should build a server config");
    }

    #[test]
    fn pem_server_config_rejects_missing_certificate_or_key() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate self-signed cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.signing_key.serialize_pem();

        let missing_cert = server_config_from_pem(b"", key_pem.as_bytes())
            .expect_err("missing certificate should fail");
        assert_eq!(missing_cert.kind(), std::io::ErrorKind::InvalidInput);
        assert!(missing_cert.to_string().contains("no certificates found"));

        let missing_key = server_config_from_pem(cert_pem.as_bytes(), b"")
            .expect_err("missing private key should fail");
        assert_eq!(missing_key.kind(), std::io::ErrorKind::InvalidInput);
        assert!(missing_key.to_string().contains("no private key found"));

        let missing_client_ca =
            server_config_from_pem_with_client_ca(cert_pem.as_bytes(), key_pem.as_bytes(), b"")
                .expect_err("mutual TLS without a client trust anchor should fail");
        assert_eq!(missing_client_ca.kind(), std::io::ErrorKind::InvalidInput);
        assert!(missing_client_ca
            .to_string()
            .contains("no certificates found in client_ca_pem"));
    }

    #[tokio::test]
    async fn tls_roundtrip_create_and_list() {
        // Install the ring crypto provider for the process (idempotent across
        // tests — a second install is a no-op error we ignore).
        crate::crypto::install_default_crypto_provider();

        let (server_config, roots) = self_signed_tls();

        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind_tls(kernel.clone(), "127.0.0.1:0", server_config)
            .await
            .expect("bind_tls");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());

        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = SyscallClient::connect_tls(addr, "localhost", client_config)
            .await
            .expect("connect_tls");

        // CreateAgent over the encrypted transport → real kernel path.
        let id = match client
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "tls-alpha".into(),
                task: "demo".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            })
            .await
            .unwrap()
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated over TLS, got {other:?}"),
        };

        // ListAgents reflects it — round-trip over TLS confirmed.
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Agents { agents } => assert!(
                agents.iter().any(|a| a.id == id && a.name == "tls-alpha"),
                "created agent should appear over TLS: {agents:?}"
            ),
            other => panic!("expected Agents over TLS, got {other:?}"),
        }
        client.close().await.unwrap();
    }

    #[tokio::test]
    async fn tls_composes_with_auth_token() {
        crate::crypto::install_default_crypto_provider();
        let (server_config, roots) = self_signed_tls();

        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind_tls(kernel, "127.0.0.1:0", server_config)
            .await
            .expect("bind_tls")
            .with_auth_token("s3cret");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());

        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = SyscallClient::connect_tls(addr, "localhost", client_config)
            .await
            .expect("connect_tls");

        // Auth still gates syscalls inside the TLS session.
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Error { message } => {
                assert!(
                    message.contains("authentication required"),
                    "got: {message}"
                )
            }
            other => panic!("expected auth-required error over TLS, got {other:?}"),
        }
        assert!(matches!(
            client.authenticate("s3cret").await.unwrap(),
            SyscallReply::Authenticated
        ));
        assert!(matches!(
            client.call(Syscall::ListAgents).await.unwrap(),
            SyscallReply::Agents { .. }
        ));
        client.close().await.unwrap();
    }

    #[tokio::test]
    async fn live_tls_reload_rotates_certificates_revokes_old_clients_and_drains_sessions() {
        crate::crypto::install_default_crypto_provider();
        let (server_one, client_one, fingerprint_one) = mutual_tls_generation();
        let (server_two, client_two, fingerprint_two) = mutual_tls_generation();

        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind_tls(kernel, "127.0.0.1:0", server_one)
            .await
            .expect("bind TLS");
        let reload = server.tls_reload_handle().expect("TLS reload handle");
        assert_eq!(reload.generation(), 1);
        let addr = server.local_addr().expect("TLS address");
        let task = tokio::spawn(server.serve());

        let mut old = SyscallClient::connect_tls(addr, "localhost", client_one.clone())
            .await
            .expect("generation-one client");
        assert_eq!(
            old.tls_peer_certificate_fingerprint(),
            Some(fingerprint_one.as_str())
        );
        assert!(matches!(
            old.call(Syscall::NodeInfo)
                .await
                .expect("old session works"),
            SyscallReply::NodeInfo { .. }
        ));
        let agent_id = match old
            .call(Syscall::CreateAgent {
                agent_id: None,
                ownership_proof: None,
                name: "tls-drain".into(),
                task: "prove in-flight request draining".into(),
                provider: "stub".into(),
                profile: "standard".into(),
                priority: 3,
            })
            .await
            .expect("create drain fixture")
        {
            SyscallReply::AgentCreated { id } => id,
            other => panic!("expected AgentCreated, got {other:?}"),
        };
        old.send(&Syscall::WaitAgent {
            agent_id,
            timeout_ms: 300,
        })
        .await
        .expect("submit bounded in-flight request");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        assert_eq!(reload.reload(server_two).expect("publish TLS reload"), 2);
        assert_eq!(reload.generation(), 2);
        assert!(
            matches!(
                old.read_reply()
                    .await
                    .expect("admitted request must finish before drain"),
                SyscallReply::Error { .. } | SyscallReply::TypedError { .. }
            ),
            "the in-flight wait should complete with its bounded timeout"
        );

        let old_session = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            old.call(Syscall::NodeInfo),
        )
        .await
        .expect("old session drain is bounded");
        assert!(
            old_session.is_err(),
            "a connection admitted under the revoked generation must close"
        );
        assert!(
            SyscallClient::connect_tls(addr, "localhost", client_one)
                .await
                .is_err(),
            "a newly presented generation-one client certificate must be rejected"
        );

        let mut current = SyscallClient::connect_tls(addr, "localhost", client_two)
            .await
            .expect("generation-two client");
        assert_eq!(
            current.tls_peer_certificate_fingerprint(),
            Some(fingerprint_two.as_str())
        );
        assert!(matches!(
            current
                .call(Syscall::NodeInfo)
                .await
                .expect("new session works"),
            SyscallReply::NodeInfo { .. }
        ));

        let invalid = server_config_from_pem(b"not a certificate", b"not a key")
            .expect_err("invalid reload material must fail validation");
        assert_eq!(invalid.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            reload.generation(),
            2,
            "failed validation must not alter the active generation"
        );

        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn live_tls_reload_enforces_individual_client_crl_revocation() {
        let (server, revoked, client_config) = mutual_tls_client_revocation();
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let server = SyscallServer::bind_tls(kernel, "127.0.0.1:0", server)
            .await
            .expect("bind TLS");
        let reload = server.tls_reload_handle().expect("TLS reload handle");
        let addr = server.local_addr().expect("TLS address");
        let task = tokio::spawn(server.serve());

        let mut admitted = SyscallClient::connect_tls(addr, "localhost", client_config.clone())
            .await
            .expect("client is valid before CRL publication");
        assert!(matches!(
            admitted
                .call(Syscall::NodeInfo)
                .await
                .expect("pre-revocation request"),
            SyscallReply::NodeInfo { .. }
        ));
        reload.reload(revoked).expect("publish CRL generation");
        assert!(
            admitted.call(Syscall::NodeInfo).await.is_err(),
            "the pre-revocation session must drain"
        );
        if let Ok(mut revoked_client) =
            SyscallClient::connect_tls(addr, "localhost", client_config).await
        {
            assert!(
                revoked_client.call(Syscall::NodeInfo).await.is_err(),
                "a server-side TLS alert must arrive before any syscall reply"
            );
        }

        let empty_crl = server_config_from_pem_with_client_ca_and_crls(b"", b"", b"", b"")
            .expect_err("missing CRL material must fail");
        assert_eq!(empty_crl.kind(), std::io::ErrorKind::InvalidInput);

        task.abort();
        let _ = task.await;
    }

    fn assert_authorization_denied(reply: SyscallReply) {
        match reply {
            SyscallReply::Error { message } => assert_eq!(message, AUTHORIZATION_DENIED),
            other => panic!("expected stable authorization denial, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn authorization_policy_classifies_every_syscall_and_agent_resource() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let tenant = kernel.create_tenant("owner").await.unwrap();
        let admin_id = kernel
            .register_user(&tenant, "admin", "admin@owner.test", Role::Admin)
            .await
            .unwrap();
        let reader_id = kernel
            .register_user(&tenant, "reader", "reader@owner.test", Role::ReadOnly)
            .await
            .unwrap();
        let admin = Principal {
            user_id: admin_id,
            tenant_id: tenant.clone(),
            role: Role::Admin,
            credential: None,
        };
        let reader = Principal {
            user_id: reader_id,
            tenant_id: tenant.clone(),
            role: Role::ReadOnly,
            credential: None,
        };
        let agent = kernel
            .create_agent_for_tenant(
                &tenant,
                AgentConfig {
                    name: "owned".into(),
                    task: "classification".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();
        let id = agent.id.to_string();
        let checkpoint = uuid::Uuid::new_v4().to_string();

        let agent_calls = vec![
            // Conversation layer: the thread id is the agent id, so the same
            // tenant-ownership check applies.
            Syscall::ThreadResume {
                thread_id: id.clone(),
            },
            Syscall::ThreadFork {
                thread_id: id.clone(),
                title: None,
            },
            Syscall::ThreadCompact {
                thread_id: id.clone(),
                focus: None,
            },
            Syscall::TurnStart {
                thread_id: id.clone(),
                turn_id: "turn".into(),
                input: "x".into(),
                mode: crate::conversation::TurnMode::Direct,
                client: crate::conversation::ClientCapabilities::default(),
                dry_run: false,
            },
            Syscall::TurnAttach {
                thread_id: id.clone(),
                turn_id: "turn".into(),
                after_sequence: None,
            },
            Syscall::TurnSteer {
                thread_id: id.clone(),
                turn_id: "turn".into(),
                text: "x".into(),
            },
            Syscall::TurnInterrupt {
                thread_id: id.clone(),
                turn_id: "turn".into(),
            },
            Syscall::TurnStatus {
                thread_id: id.clone(),
            },
            Syscall::ApprovalRulesList {
                thread_id: id.clone(),
            },
            Syscall::ApprovalRuleRevoke {
                thread_id: id.clone(),
                rule_id: "rule".into(),
            },
            Syscall::ServerRequestAnswer {
                thread_id: id.clone(),
                request_id: "request".into(),
                answer: crate::conversation::ServerRequestAnswer::Approve,
            },
            Syscall::ThreadFilesList {
                thread_id: id.clone(),
            },
            Syscall::ThreadFilesRead {
                thread_id: id.clone(),
                name: "plan.md".into(),
            },
            Syscall::ThreadCheckpointsList {
                thread_id: id.clone(),
            },
            Syscall::ThreadRewind {
                thread_id: id.clone(),
                to: None,
                scope: crate::file_checkpoints::RewindScope::Both,
                force: false,
                preview: false,
            },
            Syscall::ThreadUndo {
                thread_id: id.clone(),
                force: false,
                preview: false,
            },
            Syscall::ThreadDryRunTool {
                thread_id: id.clone(),
                tool: "read_file".into(),
                arguments: serde_json::json!({"path": "x"}),
            },
            Syscall::ThreadSkillsList {
                thread_id: id.clone(),
            },
            Syscall::ThreadSkillSet {
                thread_id: id.clone(),
                name: "skill".into(),
                scope: None,
                enabled: true,
            },
            Syscall::CloneAgent {
                agent_id: id.clone(),
                child_agent_id: uuid::Uuid::new_v4().to_string(),
                child_ownership_proof: None,
                name: "authorization fixture child".into(),
                drop_capabilities: vec![],
            },
            Syscall::PauseAgent {
                agent_id: id.clone(),
            },
            Syscall::ResumeAgent {
                agent_id: id.clone(),
            },
            Syscall::StopAgent {
                agent_id: id.clone(),
            },
            Syscall::KillAgent {
                agent_id: id.clone(),
            },
            Syscall::GetAgentStatus {
                agent_id: id.clone(),
            },
            Syscall::WaitAgent {
                agent_id: id.clone(),
                timeout_ms: 1,
            },
            Syscall::ListGenerationCheckpoints {
                agent_id: id.clone(),
            },
            Syscall::ListReceipts {
                agent_id: id.clone(),
                since: None,
                until: None,
                limit: Some(1),
            },
            Syscall::ExportReceipt {
                agent_id: id.clone(),
                receipt_id: Some(uuid::Uuid::new_v4().to_string()),
                request_id: None,
            },
            Syscall::ResumeGenerationCheckpoint {
                agent_id: id.clone(),
                checkpoint_id: checkpoint.clone(),
            },
            Syscall::DeleteGenerationCheckpoint {
                agent_id: id.clone(),
                checkpoint_id: checkpoint,
            },
            Syscall::SendMessage {
                agent_id: id.clone(),
                message: "test".into(),
            },
            Syscall::SendMessageStream {
                request_id: "request-1".into(),
                agent_id: id.clone(),
                message: "test".into(),
            },
            Syscall::CancelRequest {
                request_id: "request-1".into(),
                agent_id: id.clone(),
            },
            Syscall::CallTool {
                agent_id: id.clone(),
                tool: "read_file".into(),
                args: serde_json::json!({"path": "/tmp/x"}),
            },
            Syscall::VfsMounts {
                agent_id: id.clone(),
            },
            Syscall::VfsOpen {
                agent_id: id.clone(),
                path: "/tools/read_file".into(),
            },
            Syscall::VfsInvoke {
                agent_id: id.clone(),
                handle: uuid::Uuid::new_v4().to_string(),
                args: serde_json::json!({"path": "proof.txt"}),
            },
            Syscall::VfsClose {
                agent_id: id.clone(),
                handle: uuid::Uuid::new_v4().to_string(),
            },
            Syscall::VfsWorkspaceMounts {
                agent_id: id.clone(),
            },
            Syscall::VfsNamespaceMounts {
                agent_id: id.clone(),
            },
            Syscall::VfsOpenData {
                agent_id: id.clone(),
                path: "/memory".into(),
                rights: vec![crate::vfs::workspace::WorkspaceRight::Read],
            },
            Syscall::VfsDupData {
                agent_id: id.clone(),
                handle: "handle".into(),
                rights: vec![crate::vfs::workspace::WorkspaceRight::Read],
            },
            Syscall::VfsReadData {
                agent_id: id.clone(),
                handle: "handle".into(),
                args: empty_data_args(),
            },
            Syscall::VfsWriteData {
                agent_id: id.clone(),
                handle: "handle".into(),
                args: empty_data_args(),
            },
            Syscall::VfsListData {
                agent_id: id.clone(),
                handle: "handle".into(),
            },
            Syscall::VfsStatData {
                agent_id: id.clone(),
                handle: "handle".into(),
            },
            Syscall::VfsMountEntries {
                agent_id: id.clone(),
                path: "/tools".into(),
            },
            Syscall::VfsMount {
                agent_id: id.clone(),
                expected_table_id: "fixture-mount-table".into(),
                expected_generation: 2,
                path: "/alias".into(),
                kind: crate::vfs::mounts::MountKind::Tools,
            },
            Syscall::VfsUnmount {
                agent_id: id.clone(),
                expected_table_id: "fixture-mount-table".into(),
                expected_generation: 2,
                path: "/tools".into(),
                mount_id: uuid::Uuid::new_v4().to_string(),
            },
            Syscall::VfsOpenWorkspace {
                agent_id: id.clone(),
                request: crate::vfs::workspace::WorkspaceOpenRequest {
                    path: "/workspace/file.bin".into(),
                    kind: crate::vfs::workspace::WorkspaceKind::File,
                    rights: vec![crate::vfs::workspace::WorkspaceRight::Read],
                    allow_missing: false,
                },
            },
            Syscall::VfsOpenAt {
                agent_id: id.clone(),
                parent: uuid::Uuid::new_v4().to_string(),
                request: crate::vfs::workspace::WorkspaceOpenRequest {
                    path: "file.bin".into(),
                    kind: crate::vfs::workspace::WorkspaceKind::File,
                    rights: vec![crate::vfs::workspace::WorkspaceRight::Read],
                    allow_missing: false,
                },
            },
            Syscall::VfsDupWorkspace {
                agent_id: id.clone(),
                handle: uuid::Uuid::new_v4().to_string(),
                rights: vec![crate::vfs::workspace::WorkspaceRight::Read],
            },
            Syscall::VfsReadWorkspace {
                agent_id: id.clone(),
                handle: uuid::Uuid::new_v4().to_string(),
                offset: 0,
                max_bytes: 64,
            },
            Syscall::VfsWriteWorkspace {
                agent_id: id.clone(),
                handle: uuid::Uuid::new_v4().to_string(),
                data_base64: "AA==".into(),
            },
            Syscall::VfsListWorkspace {
                agent_id: id.clone(),
                handle: uuid::Uuid::new_v4().to_string(),
            },
            Syscall::VfsStatWorkspace {
                agent_id: id.clone(),
                handle: uuid::Uuid::new_v4().to_string(),
            },
            Syscall::AgentInfo {
                agent_id: id.clone(),
            },
            Syscall::MemoryStore {
                agent_id: id.clone(),
                content: "test".into(),
                category: None,
                options: Default::default(),
            },
            Syscall::MemoryQuery {
                agent_id: id.clone(),
                query: "test".into(),
                options: Default::default(),
            },
            Syscall::MemoryUpdate {
                agent_id: id.clone(),
                fact_id: uuid::Uuid::new_v4().to_string(),
                content: "updated".into(),
                options: Default::default(),
            },
            Syscall::MemoryDelete {
                agent_id: id.clone(),
                fact_id: uuid::Uuid::new_v4().to_string(),
                options: Default::default(),
            },
            Syscall::MemoryConsolidate {
                agent_id: id.clone(),
                action: None,
                dry_run: Some(true),
                scope: None,
                proposal_id: None,
                keep: None,
                change_id: None,
            },
            Syscall::MemoryReindex {
                agent_id: id.clone(),
            },
            Syscall::StoragePut {
                agent_id: id.clone(),
                key: "k".into(),
                value: "v".into(),
            },
            Syscall::StorageGet {
                agent_id: id.clone(),
                key: "k".into(),
            },
            Syscall::StorageList {
                agent_id: id.clone(),
            },
            Syscall::ContextPressure {
                agent_id: id.clone(),
            },
            Syscall::StorageDelete {
                agent_id: id.clone(),
                key: "k".into(),
            },
            Syscall::SnapshotContext {
                agent_id: id.clone(),
                label: "s".into(),
            },
            Syscall::RestoreSnapshot {
                agent_id: id.clone(),
                label: "s".into(),
            },
            Syscall::ListSnapshots {
                agent_id: id.clone(),
            },
            Syscall::DeleteSnapshot {
                agent_id: id.clone(),
                label: "s".into(),
            },
        ];
        for call in &agent_calls {
            let (required, action, target) = syscall_policy(call);
            // Every operation that names an existing thread or agent is
            // subject to the thread-ownership fence, except answering a
            // server request, which `conversation::authorize_answer` alone
            // decides.
            let fenced = thread_target(call, required, target);
            if matches!(call, Syscall::ServerRequestAnswer { .. }) {
                assert!(fenced.is_none(), "{action} must be left to the answer rule");
            } else {
                assert_eq!(
                    fenced.map(|(agent, _)| agent),
                    target,
                    "{action} escapes the thread-ownership fence"
                );
                let (_, access) = fenced.unwrap();
                if required == AccessLevel::ReadOnly {
                    assert_eq!(
                        access,
                        crate::conversation::ThreadAccess::Read,
                        "{action} reads, so it needs only read access"
                    );
                }
            }
            assert_eq!(target, Some(id.as_str()), "unscoped operation: {action}");
            assert!(!action.is_empty());
            if required != AccessLevel::ReadOnly {
                assert_eq!(
                    mutable_agent_target(call),
                    target,
                    "mutable agent operation {action} must be covered by destination fencing"
                );
            }
            assert!(authorize(&kernel, Some(&admin), call).await.is_ok());
            assert_eq!(
                authorize(&kernel, Some(&reader), call).await.is_ok(),
                required == AccessLevel::ReadOnly,
                "unexpected reader classification for {action}"
            );
        }

        let identity_key = kernel
            .issue_api_key(&admin.user_id, "policy-fixture")
            .await
            .unwrap();
        let identity_key_id = crate::auth::hash_secret(&identity_key);
        let unscoped_calls = vec![
            (
                Syscall::CreateTenant {
                    name: "fixture".into(),
                },
                AccessLevel::System,
            ),
            (Syscall::ListTenants, AccessLevel::System),
            (
                Syscall::RevokeTenant {
                    tenant_id: tenant.clone(),
                    confirm: true,
                },
                AccessLevel::System,
            ),
            (
                Syscall::CreateUser {
                    username: "fixture".into(),
                    email: "fixture@example.test".into(),
                    role: Role::User,
                },
                AccessLevel::Admin,
            ),
            (Syscall::ListUsers, AccessLevel::Admin),
            (
                Syscall::RevokeUser {
                    user_id: admin.user_id.clone(),
                    confirm: true,
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::IssueApiKey {
                    user_id: admin.user_id.clone(),
                    name: "fixture".into(),
                },
                AccessLevel::Admin,
            ),
            (Syscall::ListApiKeys, AccessLevel::Admin),
            (
                Syscall::RevokeApiKey {
                    key_id: identity_key_id,
                    confirm: true,
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::CreateUserForTenant {
                    tenant_id: tenant.clone(),
                    username: "fixture".into(),
                    email: "fixture@example.test".into(),
                    role: Role::User,
                },
                AccessLevel::System,
            ),
            (
                Syscall::ListUsersForTenant {
                    tenant_id: tenant.clone(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::IssueApiKeyForTenant {
                    tenant_id: tenant.clone(),
                    user_id: admin.user_id.clone(),
                    name: "fixture".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::ListApiKeysForTenant {
                    tenant_id: tenant.clone(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::CreateAgent {
                    agent_id: None,
                    ownership_proof: None,
                    name: "x".into(),
                    task: "x".into(),
                    provider: "stub".into(),
                    profile: "standard".into(),
                    priority: 3,
                },
                AccessLevel::User,
            ),
            (Syscall::ListAgents, AccessLevel::ReadOnly),
            (
                Syscall::ThreadStart {
                    agent_id: None,
                    title: None,
                    provider: None,
                    profile: None,
                },
                AccessLevel::User,
            ),
            (Syscall::ThreadList, AccessLevel::ReadOnly),
            (Syscall::GateStats, AccessLevel::System),
            (Syscall::ListProviders, AccessLevel::ReadOnly),
            (
                Syscall::Hello {
                    protocol_version: 1,
                },
                AccessLevel::ReadOnly,
            ),
            (
                Syscall::Authenticate { token: "x".into() },
                AccessLevel::ReadOnly,
            ),
            (Syscall::DescribeProtocol, AccessLevel::ReadOnly),
            (Syscall::Ping, AccessLevel::ReadOnly),
            (
                Syscall::LoadPackage {
                    manifest_toml: "x".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::TrustPackageKey {
                    publisher: "publisher".into(),
                    key_id: "key".into(),
                    public_key_hex: "00".into(),
                    valid_from: "2026-01-01T00:00:00Z".into(),
                    valid_until: None,
                    supersedes: None,
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::RevokePackageKey {
                    key_id: "key".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::PublishPackage {
                    archive_hex: "00".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::YankPackage {
                    name: "package".into(),
                    version: "1.0.0".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::FetchPackage {
                    name: "package".into(),
                    version: "1.0.0".into(),
                },
                AccessLevel::ReadOnly,
            ),
            (
                Syscall::SearchPackages {
                    query: "package".into(),
                },
                AccessLevel::ReadOnly,
            ),
            (
                Syscall::InstallPackage {
                    name: "package".into(),
                    requirement: "*".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::RollbackPackage {
                    name: "package".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::RollbackPackageExact {
                    name: "package".into(),
                    expected_version: "1.0.0".into(),
                    expected_digest: "sha256:reviewed".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::RemovePackage {
                    name: "package".into(),
                },
                AccessLevel::Admin,
            ),
            (
                Syscall::RemovePackageExact {
                    name: "package".into(),
                    expected_version: "1.0.0".into(),
                    expected_digest: "sha256:reviewed".into(),
                },
                AccessLevel::Admin,
            ),
            (Syscall::ListInstalledPackages, AccessLevel::ReadOnly),
            (
                Syscall::RunInstalledPackage {
                    name: "package".into(),
                },
                AccessLevel::Admin,
            ),
            (Syscall::NodeInfo, AccessLevel::System),
            (
                Syscall::ProveNodeIdentity {
                    challenge_hex: "00".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::SetNodeAvailability {
                    availability: crate::cluster_control::NodeAvailability::Draining,
                    expected_generation: 0,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::SetNodeProfile {
                    profile: crate::cluster_control::NodeProfile::default(),
                    expected_generation: 0,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::ListNodeControlAudit { limit: 10 },
                AccessLevel::System,
            ),
            (
                Syscall::IssueClusterJoinChallenge {
                    operation_id: None,
                    ttl_seconds: 30,
                },
                AccessLevel::System,
            ),
            (
                Syscall::RegisterClusterMember {
                    operation_id: None,
                    registration: crate::cluster_control::ClusterMemberRegistration {
                        node_id: "00000000-0000-0000-0000-000000000004".into(),
                        fingerprint: "00".repeat(32),
                        public_key: "00".repeat(32),
                        tls_server_certificate_fingerprint: None,
                        endpoint: "127.0.0.1:7443".into(),
                        server_version: "0.3.0".into(),
                        min_protocol_version: 1,
                        protocol_version: 2,
                    },
                    challenge_hex: "00".into(),
                    signature_hex: "00".into(),
                    expected_generation: None,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::PrepareClusterMemberCertificateRollout {
                    operation_id: None,
                    registration: crate::cluster_control::ClusterMemberRegistration {
                        node_id: "00000000-0000-0000-0000-000000000004".into(),
                        fingerprint: "00".repeat(32),
                        public_key: "00".repeat(32),
                        tls_server_certificate_fingerprint: Some("11".repeat(32)),
                        endpoint: "127.0.0.1:7443".into(),
                        server_version: "0.3.0".into(),
                        min_protocol_version: 1,
                        protocol_version: 2,
                    },
                    challenge_hex: "00".into(),
                    signature_hex: "00".into(),
                    expected_generation: 1,
                    prepare_ttl_seconds: 30,
                    minimum_overlap_seconds: 30,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::AbortClusterMemberCertificateRollout {
                    operation_id: None,
                    node_id: "00000000-0000-0000-0000-000000000004".into(),
                    expected_generation: 2,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::FinalizeClusterMemberCertificateRollout {
                    operation_id: None,
                    node_id: "00000000-0000-0000-0000-000000000004".into(),
                    expected_generation: 3,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::SetClusterMemberState {
                    operation_id: None,
                    node_id: "00000000-0000-0000-0000-000000000004".into(),
                    state: crate::cluster_control::ClusterMemberState::Left,
                    expected_generation: 1,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (Syscall::GetClusterMembership, AccessLevel::System),
            (
                Syscall::ListClusterMembershipAudit { limit: 10 },
                AccessLevel::System,
            ),
            (
                Syscall::ListClusterCertificateRolloutAudit { limit: 10 },
                AccessLevel::System,
            ),
            (
                Syscall::ClaimClusterAgentOwnership {
                    operation_id: None,
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    owner_node_id: "00000000-0000-0000-0000-000000000004".into(),
                    ttl_seconds: 30,
                    expected_fencing_token: None,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::RenewClusterAgentOwnership {
                    operation_id: None,
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    owner_node_id: "00000000-0000-0000-0000-000000000004".into(),
                    fencing_token: 1,
                    ttl_seconds: 30,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::ReleaseClusterAgentOwnership {
                    operation_id: None,
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    owner_node_id: "00000000-0000-0000-0000-000000000004".into(),
                    fencing_token: 1,
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::GetClusterAgentOwnership {
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    require_active: false,
                },
                AccessLevel::System,
            ),
            (
                Syscall::ListClusterAgentOwnerships {
                    after_agent_id: None,
                    limit: 10,
                },
                AccessLevel::System,
            ),
            (
                Syscall::ListClusterAgentOwnershipAudit {
                    agent_id: None,
                    limit: 10,
                },
                AccessLevel::System,
            ),
            (
                Syscall::InstallAgentMutationFence {
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    cluster_id: "00000000-0000-0000-0000-000000000005".into(),
                    owner_node_id: "00000000-0000-0000-0000-000000000004".into(),
                    authority_term: 1,
                    authority_generation: 1,
                    fencing_token: 1,
                    proof_expires_at: Utc::now() + chrono::Duration::seconds(60),
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::RetireAgentMutationFence {
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    cluster_id: "00000000-0000-0000-0000-000000000005".into(),
                    owner_node_id: "00000000-0000-0000-0000-000000000004".into(),
                    authority_term: 1,
                    authority_generation: 1,
                    fencing_token: 1,
                    proof_expires_at: Utc::now() + chrono::Duration::seconds(60),
                    reason: "test".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::GetAgentMutationFence {
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::ListAgentMutationFenceAudit {
                    agent_id: None,
                    limit: 10,
                },
                AccessLevel::System,
            ),
            (
                Syscall::FencedAgentMutation {
                    agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    proof: AgentMutationFenceProof {
                        cluster_id: "00000000-0000-0000-0000-000000000005".into(),
                        owner_node_id: "00000000-0000-0000-0000-000000000004".into(),
                        authority_term: 1,
                        authority_generation: 1,
                        fencing_token: 1,
                        proof_expires_at: Utc::now() + chrono::Duration::seconds(60),
                    },
                    mutation: Box::new(Syscall::PauseAgent {
                        agent_id: "00000000-0000-0000-0000-000000000001".into(),
                    }),
                },
                AccessLevel::System,
            ),
            (Syscall::Metrics, AccessLevel::System),
            (Syscall::OperatorSnapshot, AccessLevel::ReadOnly),
            (Syscall::ListOperatorTunables, AccessLevel::System),
            (
                Syscall::SetOperatorTunable {
                    name: crate::operator_control::MAX_AGENTS.into(),
                    value: 1,
                    expected_revision: 1,
                },
                AccessLevel::System,
            ),
            (
                Syscall::RollbackOperatorTunable {
                    name: crate::operator_control::MAX_AGENTS.into(),
                    target_revision: 1,
                    expected_revision: 2,
                },
                AccessLevel::System,
            ),
            (
                Syscall::ListOperatorTunableAudit {
                    name: None,
                    limit: 10,
                },
                AccessLevel::System,
            ),
            (
                Syscall::CreateStorageBackup {
                    backup_root: "backups".into(),
                    name: "nightly".into(),
                },
                AccessLevel::System,
            ),
            (
                Syscall::EnforceStorageBackupRetention {
                    backup_root: "backups".into(),
                    keep_latest: 1,
                    max_age_seconds: 86_400,
                    dry_run: true,
                    confirm: false,
                },
                AccessLevel::System,
            ),
            (Syscall::StorageBackupStatus, AccessLevel::System),
            (Syscall::StorageDataInventory, AccessLevel::System),
            (Syscall::ReceiptPublicKey, AccessLevel::ReadOnly),
            (
                Syscall::EraseData {
                    target: DataErasureTarget::Agent {
                        agent_id: uuid::Uuid::new_v4().to_string(),
                    },
                    confirm: true,
                },
                AccessLevel::System,
            ),
            (Syscall::ListServices, AccessLevel::System),
            (
                Syscall::StartService { name: "x".into() },
                AccessLevel::System,
            ),
            (
                Syscall::StopService { name: "x".into() },
                AccessLevel::System,
            ),
            (
                Syscall::RestartService { name: "x".into() },
                AccessLevel::System,
            ),
            (Syscall::ReloadServices, AccessLevel::System),
            (
                Syscall::ListServiceHistory {
                    name: None,
                    limit: 10,
                },
                AccessLevel::System,
            ),
        ];
        for (call, expected) in &unscoped_calls {
            let (required, action, target) = syscall_policy(call);
            assert_eq!(required, *expected, "wrong access level for {action}");
            assert!(target.is_none(), "unexpected agent target for {action}");
            assert_eq!(
                authorize(&kernel, Some(&admin), call).await.is_ok(),
                *expected != AccessLevel::System,
                "unexpected admin classification for {action}"
            );
            assert_eq!(
                authorize(&kernel, Some(&reader), call).await.is_ok(),
                *expected == AccessLevel::ReadOnly,
                "unexpected reader classification for {action}"
            );
            assert!(
                authorize(&kernel, None, call).await.is_ok(),
                "trusted-system path must remain explicit for {action}"
            );
        }

        // syscall_policy is an exhaustive match. This table additionally feeds
        // every concrete operation through serde and proves that the published
        // machine-readable request schema has neither omissions nor extras.
        let calls = agent_calls
            .iter()
            .chain(unscoped_calls.iter().map(|(call, _)| call))
            .collect::<Vec<_>>();
        let fixture_tags = calls
            .iter()
            .map(|call| {
                serde_json::to_value(call)
                    .unwrap()
                    .get("op")
                    .and_then(serde_json::Value::as_str)
                    .unwrap()
                    .to_string()
            })
            .collect::<std::collections::HashSet<_>>();
        let schema = crate::wire_contract::protocol_description();
        let schema_tags = schema.request_schema["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .map(|variant| {
                variant["properties"]["op"]["const"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(calls.len(), 153);
        assert_eq!(fixture_tags, schema_tags);
    }

    #[tokio::test]
    async fn data_erasure_is_system_only_confirmed_and_returns_private_receipt() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let tenant = kernel.create_tenant("wire-erasure").await.unwrap();
        let admin_id = kernel
            .register_user(&tenant, "admin", "admin@wire-erasure.test", Role::Admin)
            .await
            .unwrap();
        let admin = Principal {
            user_id: admin_id,
            tenant_id: tenant.clone(),
            role: Role::Admin,
            credential: None,
        };
        let agent = kernel
            .create_agent_for_tenant(
                &tenant,
                AgentConfig {
                    name: "erase-me".into(),
                    task: "private task".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();
        let target = DataErasureTarget::Agent {
            agent_id: agent.id.to_string(),
        };

        assert_authorization_denied(
            dispatch_scoped(
                &kernel,
                Syscall::EraseData {
                    target: target.clone(),
                    confirm: true,
                },
                Some(&admin),
            )
            .await,
        );
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::EraseData {
                    target: target.clone(),
                    confirm: false,
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("confirmation")
        ));
        assert_eq!(
            kernel.context_manager.agent_tenant(agent.id).unwrap(),
            Some(tenant.clone())
        );

        let receipt = match dispatch(
            &kernel,
            Syscall::EraseData {
                target,
                confirm: true,
            },
        )
        .await
        {
            SyscallReply::DataErased {
                receipt: Some(receipt),
            } => receipt,
            other => panic!("expected erasure receipt, got {other:?}"),
        };
        let encoded = serde_json::to_string(&receipt).unwrap();
        assert!(!encoded.contains(&agent.id.to_string()));
        assert!(!encoded.contains(&tenant));
        assert!(!encoded.contains("private task"));
        assert!(kernel
            .context_manager
            .agent_tenant(agent.id)
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn backup_retention_is_system_only_and_requires_delete_confirmation() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let tenant = kernel.create_tenant("retention-wire").await.unwrap();
        let user_id = kernel
            .register_user(&tenant, "admin", "admin@retention-wire.test", Role::Admin)
            .await
            .unwrap();
        let admin = Principal {
            user_id,
            tenant_id: tenant,
            role: Role::Admin,
            credential: None,
        };
        let root =
            std::env::temp_dir().join(format!("starlings-wire-retention-{}", uuid::Uuid::new_v4()));
        kernel.context_manager.create_backup(&root, "one").unwrap();
        let preview = Syscall::EnforceStorageBackupRetention {
            backup_root: root.to_string_lossy().into_owned(),
            keep_latest: 1,
            max_age_seconds: 60,
            dry_run: true,
            confirm: false,
        };

        assert_authorization_denied(dispatch_scoped(&kernel, preview.clone(), Some(&admin)).await);
        assert!(matches!(
            dispatch(&kernel, preview).await,
            SyscallReply::StorageBackupRetention { report }
                if report.dry_run && report.retained.len() == 1
        ));
        assert!(matches!(
            dispatch(
                &kernel,
                Syscall::EnforceStorageBackupRetention {
                    backup_root: root.to_string_lossy().into_owned(),
                    keep_latest: 1,
                    max_age_seconds: 60,
                    dry_run: false,
                    confirm: false,
                },
            )
            .await,
            SyscallReply::Error { message } if message.contains("explicit confirmation")
        ));
        assert!(root.join("one").exists());
        assert_authorization_denied(
            dispatch_scoped(&kernel, Syscall::StorageBackupStatus, Some(&admin)).await,
        );
        assert!(matches!(
            dispatch(&kernel, Syscall::StorageBackupStatus).await,
            SyscallReply::StorageBackupStatus { maintenance } if !maintenance.enabled
        ));
        assert_authorization_denied(
            dispatch_scoped(&kernel, Syscall::StorageDataInventory, Some(&admin)).await,
        );
        let inventory = match dispatch(&kernel, Syscall::StorageDataInventory).await {
            SyscallReply::StorageDataInventory { inventory } => inventory,
            other => panic!("unexpected inventory reply: {other:?}"),
        };
        assert_eq!(
            inventory.schema_version,
            crate::data_inventory::STORAGE_DATA_INVENTORY_SCHEMA_VERSION
        );
        assert_eq!(
            inventory.database_schema_version,
            crate::schema::CURRENT_SCHEMA_VERSION
        );
        assert!(inventory
            .entries
            .iter()
            .any(|entry| entry.id == "sqlite/contexts"));
        assert!(inventory
            .entries
            .iter()
            .any(|entry| entry.id == "external/provider-request-and-retention"));
        let encoded = serde_json::to_string(&inventory).unwrap();
        assert!(!encoded.contains("127.0.0.1"));
        assert!(!encoded.contains("auth_token"));
        assert!(!encoded.contains("bearer"));
        assert!(!encoded.contains("credential_value"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn tenant_authorizer_denies_every_foreign_agent_operation() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let tenant_a = kernel.create_tenant("a").await.unwrap();
        let tenant_b = kernel.create_tenant("b").await.unwrap();
        let user_a = kernel
            .register_user(&tenant_a, "alice", "alice@a.test", Role::Admin)
            .await
            .unwrap();
        let principal_a = Principal {
            user_id: user_a,
            tenant_id: tenant_a,
            role: Role::Admin,
            credential: None,
        };
        let foreign = kernel
            .create_agent_for_tenant(
                &tenant_b,
                AgentConfig {
                    name: "foreign".into(),
                    task: "private".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();
        let id = foreign.id.to_string();

        let calls = vec![
            Syscall::PauseAgent {
                agent_id: id.clone(),
            },
            Syscall::ResumeAgent {
                agent_id: id.clone(),
            },
            Syscall::StopAgent {
                agent_id: id.clone(),
            },
            Syscall::KillAgent {
                agent_id: id.clone(),
            },
            Syscall::GetAgentStatus {
                agent_id: id.clone(),
            },
            Syscall::WaitAgent {
                agent_id: id.clone(),
                timeout_ms: 1,
            },
            Syscall::ListGenerationCheckpoints {
                agent_id: id.clone(),
            },
            Syscall::ResumeGenerationCheckpoint {
                agent_id: id.clone(),
                checkpoint_id: uuid::Uuid::new_v4().to_string(),
            },
            Syscall::DeleteGenerationCheckpoint {
                agent_id: id.clone(),
                checkpoint_id: uuid::Uuid::new_v4().to_string(),
            },
            Syscall::SendMessage {
                agent_id: id.clone(),
                message: "probe".into(),
            },
            Syscall::CallTool {
                agent_id: id.clone(),
                tool: "read_file".into(),
                args: serde_json::json!({"path": "/tmp/x"}),
            },
            Syscall::AgentInfo {
                agent_id: id.clone(),
            },
            Syscall::MemoryStore {
                agent_id: id.clone(),
                content: "poison".into(),
                category: None,
                options: Default::default(),
            },
            Syscall::MemoryQuery {
                agent_id: id.clone(),
                query: "private".into(),
                options: Default::default(),
            },
            Syscall::MemoryUpdate {
                agent_id: id.clone(),
                fact_id: uuid::Uuid::new_v4().to_string(),
                content: "poison".into(),
                options: Default::default(),
            },
            Syscall::MemoryDelete {
                agent_id: id.clone(),
                fact_id: uuid::Uuid::new_v4().to_string(),
                options: Default::default(),
            },
            Syscall::MemoryReindex {
                agent_id: id.clone(),
            },
            Syscall::StoragePut {
                agent_id: id.clone(),
                key: "k".into(),
                value: "v".into(),
            },
            Syscall::StorageGet {
                agent_id: id.clone(),
                key: "k".into(),
            },
            Syscall::StorageList {
                agent_id: id.clone(),
            },
            Syscall::ContextPressure {
                agent_id: id.clone(),
            },
            Syscall::StorageDelete {
                agent_id: id.clone(),
                key: "k".into(),
            },
            Syscall::SnapshotContext {
                agent_id: id.clone(),
                label: "x".into(),
            },
            Syscall::RestoreSnapshot {
                agent_id: id.clone(),
                label: "x".into(),
            },
            Syscall::ListSnapshots {
                agent_id: id.clone(),
            },
            Syscall::DeleteSnapshot {
                agent_id: id,
                label: "x".into(),
            },
        ];

        for call in calls {
            assert_authorization_denied(dispatch_scoped(&kernel, call, Some(&principal_a)).await);
        }
        assert!(
            kernel
                .observability
                .get_activity_log(foreign.id, None)
                .iter()
                .any(|entry| entry.action_type == "authorization_deny"),
            "foreign-resource denials must be auditable"
        );
    }

    #[tokio::test]
    async fn operator_snapshot_is_live_and_tenant_scoped() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let tenant_a = kernel.create_tenant("ops-a").await.unwrap();
        let tenant_b = kernel.create_tenant("ops-b").await.unwrap();
        let user_a = kernel
            .register_user(&tenant_a, "operator", "ops@a.test", Role::ReadOnly)
            .await
            .unwrap();
        let principal_a = Principal {
            user_id: user_a,
            tenant_id: tenant_a.clone(),
            role: Role::ReadOnly,
            credential: None,
        };
        let own = kernel
            .create_agent_for_tenant(
                &tenant_a,
                AgentConfig {
                    name: "visible".into(),
                    task: "owned".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();
        let foreign = kernel
            .create_agent_for_tenant(
                &tenant_b,
                AgentConfig {
                    name: "secret-foreign-name".into(),
                    task: "private".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();

        let tenant_snapshot =
            match dispatch_scoped(&kernel, Syscall::OperatorSnapshot, Some(&principal_a)).await {
                SyscallReply::OperatorSnapshot { snapshot } => snapshot,
                other => panic!("expected operator snapshot, got {other:?}"),
            };
        assert_eq!(tenant_snapshot.scope, format!("tenant:{tenant_a}"));
        assert_eq!(tenant_snapshot.agents.len(), 1);
        assert_eq!(tenant_snapshot.agents[0].id, own.id.to_string());
        assert!(!tenant_snapshot.agents.iter().any(
            |agent| agent.id == foreign.id.to_string() || agent.name.contains("secret-foreign")
        ));
        assert!(tenant_snapshot.system_metrics.is_none());
        assert!(tenant_snapshot.services.is_none());
        assert!(tenant_snapshot.global_spend_usd.is_none());
        assert!(tenant_snapshot.tunables.is_none());
        assert_eq!(tenant_snapshot.total_visible_agents, 1);
        assert!(!tenant_snapshot.agents_truncated);
        assert!(tenant_snapshot.agents[0].cgroup.is_some());
        assert!(!tenant_snapshot.agents[0].namespace_details.is_empty());

        kernel.pause_agent(own.id).await.unwrap();
        let paused =
            match dispatch_scoped(&kernel, Syscall::OperatorSnapshot, Some(&principal_a)).await {
                SyscallReply::OperatorSnapshot { snapshot } => snapshot,
                other => panic!("expected operator snapshot, got {other:?}"),
            };
        assert_eq!(paused.agents[0].state, "Paused");
        assert_eq!(paused.agents[0].scheduler_state, "paused");
        assert!(paused.agents[0].sandbox_active);

        kernel.kill_agent(own.id).await.unwrap();
        let stopped =
            match dispatch_scoped(&kernel, Syscall::OperatorSnapshot, Some(&principal_a)).await {
                SyscallReply::OperatorSnapshot { snapshot } => snapshot,
                other => panic!("expected operator snapshot, got {other:?}"),
            };
        assert_eq!(stopped.agents[0].state, "Stopped");
        assert_eq!(stopped.agents[0].scheduler_state, "stopped");
        assert!(!stopped.agents[0].sandbox_active);

        let system = match dispatch(&kernel, Syscall::OperatorSnapshot).await {
            SyscallReply::OperatorSnapshot { snapshot } => snapshot,
            other => panic!("expected system snapshot, got {other:?}"),
        };
        assert_eq!(system.agents.len(), 2);
        let metrics = system.system_metrics.as_ref().unwrap();
        assert_eq!(metrics.agent_count as usize, system.total_visible_agents);
        assert_eq!(metrics.gate, system.scoped_gate_decisions);
        assert!(system.services.is_some());
        assert!(system.tunables.is_some());
    }

    #[tokio::test]
    async fn operator_snapshot_bounds_slow_provider_health_probes() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        kernel
            .register_provider(Arc::new(SlowHealthProvider {
                id: "slow-health".into(),
            }))
            .unwrap();
        let current = kernel
            .operator_control
            .list()
            .unwrap()
            .into_iter()
            .find(|tunable| tunable.name == crate::operator_control::PROVIDER_PROBE_TIMEOUT_MS)
            .unwrap();
        kernel
            .operator_control
            .set(&current.name, 50, current.revision, "provider-timeout-test")
            .await
            .unwrap();

        let started = std::time::Instant::now();
        let snapshot = match dispatch(&kernel, Syscall::OperatorSnapshot).await {
            SyscallReply::OperatorSnapshot { snapshot } => snapshot,
            other => panic!("expected operator snapshot, got {other:?}"),
        };
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "a provider health probe must not block the operator API"
        );
        let provider = snapshot
            .providers
            .iter()
            .find(|provider| provider.id == "slow-health")
            .expect("registered provider must remain visible after timeout");
        assert!(!provider.available);
        assert!(provider.probe_timed_out);
        assert!(provider
            .probe_duration_ms
            .is_some_and(|duration| duration >= 50));
    }

    #[tokio::test]
    async fn operator_tunables_are_durable_audited_atomic_and_enforced() {
        let db_path = std::env::temp_dir().join(format!(
            "starlings-operator-tunables-{}.sqlite",
            uuid::Uuid::new_v4()
        ));
        {
            let kernel = AgentKernelImpl::with_db_path(&db_path).unwrap();
            let initial = match dispatch(&kernel, Syscall::ListOperatorTunables).await {
                SyscallReply::OperatorTunables { tunables } => tunables,
                other => panic!("expected tunables, got {other:?}"),
            };
            let max_agents = initial
                .iter()
                .find(|tunable| tunable.name == crate::operator_control::MAX_AGENTS)
                .unwrap();
            assert_eq!(max_agents.value, 0);
            assert_eq!(max_agents.revision, 1);

            let tenant = kernel.create_tenant("denied-ops").await.unwrap();
            let user = kernel
                .register_user(&tenant, "admin", "admin@denied.test", Role::Admin)
                .await
                .unwrap();
            let tenant_admin = Principal {
                user_id: user,
                tenant_id: tenant,
                role: Role::Admin,
                credential: None,
            };
            assert_authorization_denied(
                dispatch_scoped(
                    &kernel,
                    Syscall::SetOperatorTunable {
                        name: crate::operator_control::MAX_AGENTS.into(),
                        value: 9,
                        expected_revision: 1,
                    },
                    Some(&tenant_admin),
                )
                .await,
            );

            let applied = match dispatch(
                &kernel,
                Syscall::SetOperatorTunable {
                    name: crate::operator_control::MAX_AGENTS.into(),
                    value: 1,
                    expected_revision: 1,
                },
            )
            .await
            {
                SyscallReply::OperatorTunable { tunable } => tunable,
                other => panic!("expected applied tunable, got {other:?}"),
            };
            assert_eq!(applied.value, 1);
            assert_eq!(applied.revision, 2);

            let config = |name: &str| AgentConfig {
                name: name.into(),
                task: "bounded creation".into(),
                llm_provider: "stub".into(),
                permission_profile: "standard".into(),
                priority: Priority::default(),
                sandbox_config: None,
            };
            let (left, right) = tokio::join!(
                kernel.create_agent_full(config("left")),
                kernel.create_agent_full(config("right"))
            );
            assert_eq!(
                usize::from(left.is_ok()) + usize::from(right.is_ok()),
                1,
                "compare-and-create must enforce max_agents atomically"
            );
            let rejected = left.err().or_else(|| right.err()).unwrap().to_string();
            assert!(rejected.contains("kernel.max_agents"));

            assert!(matches!(
                dispatch(
                    &kernel,
                    Syscall::SetOperatorTunable {
                        name: crate::operator_control::MAX_AGENTS.into(),
                        value: 1_000_001,
                        expected_revision: 2,
                    },
                )
                .await,
                SyscallReply::Error { .. }
            ));
            assert!(matches!(
                dispatch(
                    &kernel,
                    Syscall::SetOperatorTunable {
                        name: crate::operator_control::MAX_AGENTS.into(),
                        value: 2,
                        expected_revision: 1,
                    },
                )
                .await,
                SyscallReply::Error { .. }
            ));

            let restored = match dispatch(
                &kernel,
                Syscall::RollbackOperatorTunable {
                    name: crate::operator_control::MAX_AGENTS.into(),
                    target_revision: 1,
                    expected_revision: 2,
                },
            )
            .await
            {
                SyscallReply::OperatorTunable { tunable } => tunable,
                other => panic!("expected rollback, got {other:?}"),
            };
            assert_eq!(restored.value, 0);
            assert_eq!(restored.revision, 3);
            let persisted_package = crate::agent_package::AgentManifest::from_toml_str(
                "name = \"after-rollback-package\"\ntask = \"durable package view\"",
            )
            .unwrap();
            crate::agent_package::load_package(&kernel, &persisted_package)
                .await
                .expect("rollback must update live admission");

            let audit = match dispatch(
                &kernel,
                Syscall::ListOperatorTunableAudit {
                    name: Some(crate::operator_control::MAX_AGENTS.into()),
                    limit: 100,
                },
            )
            .await
            {
                SyscallReply::OperatorTunableAudit { entries } => entries,
                other => panic!("expected audit, got {other:?}"),
            };
            assert!(audit.iter().any(|entry| {
                entry.outcome == "denied"
                    && entry
                        .reason
                        .as_deref()
                        .is_some_and(|reason| reason.contains("authorization denied"))
            }));
            assert!(
                audit
                    .iter()
                    .filter(|entry| entry.outcome == "denied")
                    .count()
                    >= 3
            );
            assert!(audit
                .iter()
                .any(|entry| entry.action == "rollback" && entry.effective_value == Some(0)));
        }

        {
            let restarted = AgentKernelImpl::with_db_path(&db_path).unwrap();
            let persisted = restarted.operator_control.list().unwrap();
            let max_agents = persisted
                .iter()
                .find(|tunable| tunable.name == crate::operator_control::MAX_AGENTS)
                .unwrap();
            assert_eq!(max_agents.value, 0);
            assert_eq!(max_agents.revision, 3);
            assert_eq!(
                restarted.syscall_gate.stats(),
                crate::syscall_gate::GateStats::default(),
                "ephemeral decision counters reset on process restart"
            );
            assert!(restarted
                .operator_control
                .audit(Some(crate::operator_control::MAX_AGENTS), 100)
                .unwrap()
                .iter()
                .any(|entry| entry.action == "rollback"));
            let snapshot = match dispatch(&restarted, Syscall::OperatorSnapshot).await {
                SyscallReply::OperatorSnapshot { snapshot } => snapshot,
                other => panic!("expected restarted snapshot, got {other:?}"),
            };
            assert!(snapshot
                .packages
                .iter()
                .any(|package| package.name == "after-rollback-package"));
        }
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    #[tokio::test]
    async fn package_and_gate_views_are_tenant_scoped() {
        let kernel = AgentKernelImpl::new().unwrap();
        let tenant_a = kernel.create_tenant("view-a").await.unwrap();
        let tenant_b = kernel.create_tenant("view-b").await.unwrap();
        let user_a = kernel
            .register_user(&tenant_a, "a", "a@view.test", Role::User)
            .await
            .unwrap();
        let user_b = kernel
            .register_user(&tenant_b, "b", "b@view.test", Role::User)
            .await
            .unwrap();
        let principal_a = Principal {
            user_id: user_a,
            tenant_id: tenant_a.clone(),
            role: Role::User,
            credential: None,
        };
        let principal_b = Principal {
            user_id: user_b,
            tenant_id: tenant_b.clone(),
            role: Role::User,
            credential: None,
        };
        let package_a = crate::agent_package::AgentManifest::from_toml_str(
            "name = \"tenant-a-package\"\ntask = \"private-a\"\nprofile = \"read-only\"",
        )
        .unwrap();
        let package_b = crate::agent_package::AgentManifest::from_toml_str(
            "name = \"tenant-b-package\"\ntask = \"private-b\"\nprofile = \"read-only\"",
        )
        .unwrap();
        let agent_a = crate::agent_package::load_package_for_tenant(&kernel, &tenant_a, &package_a)
            .await
            .unwrap();
        let agent_b = crate::agent_package::load_package_for_tenant(&kernel, &tenant_b, &package_b)
            .await
            .unwrap();

        let denied_write = |agent_id: uuid::Uuid| Syscall::CallTool {
            agent_id: agent_id.to_string(),
            tool: "write_file".into(),
            args: serde_json::json!({"path": "blocked.txt", "content": "x"}),
        };
        assert!(matches!(
            dispatch_scoped(&kernel, denied_write(agent_a.id), Some(&principal_a)).await,
            SyscallReply::Error { .. }
        ));
        for _ in 0..2 {
            assert!(matches!(
                dispatch_scoped(&kernel, denied_write(agent_b.id), Some(&principal_b)).await,
                SyscallReply::Error { .. }
            ));
        }

        let snapshot_a =
            match dispatch_scoped(&kernel, Syscall::OperatorSnapshot, Some(&principal_a)).await {
                SyscallReply::OperatorSnapshot { snapshot } => snapshot,
                other => panic!("expected tenant A snapshot, got {other:?}"),
            };
        let snapshot_b =
            match dispatch_scoped(&kernel, Syscall::OperatorSnapshot, Some(&principal_b)).await {
                SyscallReply::OperatorSnapshot { snapshot } => snapshot,
                other => panic!("expected tenant B snapshot, got {other:?}"),
            };
        assert_eq!(snapshot_a.packages.len(), 1);
        assert_eq!(snapshot_a.packages[0].name, "tenant-a-package");
        assert_eq!(snapshot_b.packages.len(), 1);
        assert_eq!(snapshot_b.packages[0].name, "tenant-b-package");
        assert_eq!(snapshot_a.scoped_gate_decisions.denied_capability, 1);
        assert_eq!(snapshot_b.scoped_gate_decisions.denied_capability, 2);
        assert_eq!(snapshot_a.agents[0].gate_decisions.denied_capability, 1);
        assert_eq!(snapshot_b.agents[0].gate_decisions.denied_capability, 2);
        let encoded_a = serde_json::to_string(&snapshot_a).unwrap();
        assert!(!encoded_a.contains("tenant-b-package"));
        assert!(!encoded_a.contains("private-b"));

        let system = match dispatch(&kernel, Syscall::OperatorSnapshot).await {
            SyscallReply::OperatorSnapshot { snapshot } => snapshot,
            other => panic!("expected system snapshot, got {other:?}"),
        };
        assert_eq!(system.packages.len(), 2);
        assert_eq!(
            system.scoped_gate_decisions.denied_capability,
            snapshot_a.scoped_gate_decisions.denied_capability
                + snapshot_b.scoped_gate_decisions.denied_capability
        );
    }

    #[tokio::test]
    async fn concurrent_lifecycle_and_reconfigure_snapshots_are_structurally_valid() {
        let kernel = AgentKernelImpl::new().unwrap();
        let agent = kernel
            .create_agent_full(AgentConfig {
                name: "snapshot-race".into(),
                task: "exercise barrier".into(),
                llm_provider: "stub".into(),
                permission_profile: "standard".into(),
                priority: Priority::default(),
                sandbox_config: None,
            })
            .await
            .unwrap();

        let mutate_lifecycle = async {
            for _ in 0..20 {
                kernel.pause_agent(agent.id).await.unwrap();
                kernel.resume_agent(agent.id).await.unwrap();
            }
        };
        let reconfigure = async {
            for index in 0..20 {
                let current = kernel
                    .operator_control
                    .list()
                    .unwrap()
                    .into_iter()
                    .find(|tunable| {
                        tunable.name == crate::operator_control::PROVIDER_PROBE_TIMEOUT_MS
                    })
                    .unwrap();
                kernel
                    .operator_control
                    .set(
                        &current.name,
                        if index % 2 == 0 { 100 } else { 200 },
                        current.revision,
                        "concurrency-test",
                    )
                    .await
                    .unwrap();
            }
        };
        let observe = async {
            for _ in 0..80 {
                let snapshot = match dispatch(&kernel, Syscall::OperatorSnapshot).await {
                    SyscallReply::OperatorSnapshot { snapshot } => snapshot,
                    other => panic!("expected snapshot, got {other:?}"),
                };
                let agent = snapshot
                    .agents
                    .iter()
                    .find(|entry| entry.id == agent.id.to_string())
                    .unwrap();
                match agent.state.as_str() {
                    "Running" => {
                        assert!(agent.sandbox_active);
                        assert!(agent.cgroup.is_some());
                        assert!(
                            matches!(agent.scheduler_state.as_str(), "queued" | "running"),
                            "running lifecycle state cannot pair with scheduler state {:?}",
                            agent.scheduler_state
                        );
                    }
                    "Paused" => {
                        assert!(agent.sandbox_active);
                        assert!(agent.cgroup.is_some());
                        assert_eq!(agent.scheduler_state, "paused");
                    }
                    other => panic!("impossible concurrent state {other:?}"),
                }
            }
        };
        tokio::join!(mutate_lifecycle, reconfigure, observe);

        kernel.kill_agent(agent.id).await.unwrap();
        let stopped = match dispatch(&kernel, Syscall::OperatorSnapshot).await {
            SyscallReply::OperatorSnapshot { snapshot } => snapshot,
            other => panic!("expected snapshot, got {other:?}"),
        };
        let stopped = stopped
            .agents
            .iter()
            .find(|entry| entry.id == agent.id.to_string())
            .unwrap();
        assert_eq!(stopped.state, "Stopped");
        assert_eq!(stopped.scheduler_state, "stopped");
        assert!(!stopped.sandbox_active);
        assert!(stopped.cgroup.is_none());
    }

    #[tokio::test]
    async fn rbac_is_fail_closed_and_package_agents_keep_tenant_ownership() {
        let kernel = AgentKernelImpl::new().expect("kernel new");
        let tenant = kernel.create_tenant("acme").await.unwrap();
        let read_only_id = kernel
            .register_user(&tenant, "reader", "reader@acme.test", Role::ReadOnly)
            .await
            .unwrap();
        let admin_id = kernel
            .register_user(&tenant, "admin", "admin@acme.test", Role::Admin)
            .await
            .unwrap();
        let read_only = Principal {
            user_id: read_only_id,
            tenant_id: tenant.clone(),
            role: Role::ReadOnly,
            credential: None,
        };
        let admin = Principal {
            user_id: admin_id,
            tenant_id: tenant.clone(),
            role: Role::Admin,
            credential: None,
        };
        let agent = kernel
            .create_agent_for_tenant(
                &tenant,
                AgentConfig {
                    name: "owned".into(),
                    task: "readable".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();

        assert!(matches!(
            dispatch_scoped(
                &kernel,
                Syscall::AgentInfo {
                    agent_id: agent.id.to_string()
                },
                Some(&read_only)
            )
            .await,
            SyscallReply::AgentInfo { .. }
        ));
        assert_authorization_denied(
            dispatch_scoped(
                &kernel,
                Syscall::StoragePut {
                    agent_id: agent.id.to_string(),
                    key: "k".into(),
                    value: "v".into(),
                },
                Some(&read_only),
            )
            .await,
        );
        assert_authorization_denied(dispatch_scoped(&kernel, Syscall::Metrics, Some(&admin)).await);
        assert_authorization_denied(
            dispatch_scoped(&kernel, Syscall::ListServices, Some(&admin)).await,
        );

        let manifest_toml = r#"
name = "tenant-package"
task = "stay scoped"
provider = "stub"
profile = "standard"
"#;
        let created = dispatch_scoped(
            &kernel,
            Syscall::LoadPackage {
                manifest_toml: manifest_toml.into(),
            },
            Some(&admin),
        )
        .await;
        let id = match created {
            SyscallReply::AgentCreated { id } => uuid::Uuid::parse_str(&id).unwrap(),
            other => panic!("expected tenant package creation, got {other:?}"),
        };
        assert_eq!(
            kernel.context_manager.agent_tenant(id).unwrap(),
            Some(tenant)
        );
    }

    #[tokio::test]
    async fn revoked_tenant_session_loses_authority_without_reconnect() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let tenant = kernel.create_tenant("revocation").await.unwrap();
        let user = kernel
            .register_user(&tenant, "alice", "alice@revocation.test", Role::User)
            .await
            .unwrap();
        let token = kernel.open_session(&user).await.unwrap();
        let server = SyscallServer::bind(kernel.clone(), "127.0.0.1:0")
            .await
            .expect("bind")
            .with_auth_token("system-secret");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Error { message } => assert_eq!(message, "authentication required"),
            other => panic!("unauthenticated tenant connection was accepted: {other:?}"),
        }
        assert!(matches!(
            client.authenticate(token.clone()).await.unwrap(),
            SyscallReply::Authenticated
        ));
        assert!(matches!(
            client.call(Syscall::ListAgents).await.unwrap(),
            SyscallReply::Agents { .. }
        ));

        assert!(kernel.revoke_session(&token).await.unwrap());
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Error { message } => assert_eq!(message, "authentication required"),
            other => panic!("revoked session retained authority: {other:?}"),
        }
        match client.authenticate(token).await.unwrap() {
            SyscallReply::Error { message } => assert_eq!(message, "authentication failed"),
            other => panic!("revoked token was accepted again: {other:?}"),
        }
    }

    #[tokio::test]
    async fn failed_reauthentication_clears_the_previous_wire_identity() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let tenant = kernel.create_tenant("reauth").await.unwrap();
        let user = kernel
            .register_user(&tenant, "alice", "alice@reauth.test", Role::User)
            .await
            .unwrap();
        let token = kernel.open_session(&user).await.unwrap();
        let server = SyscallServer::bind(kernel, "127.0.0.1:0")
            .await
            .expect("bind")
            .with_auth_token("system-secret");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let mut client = SyscallClient::connect(addr).await.unwrap();

        assert!(matches!(
            client.authenticate(token).await.unwrap(),
            SyscallReply::Authenticated
        ));
        assert!(matches!(
            client.authenticate("invalid-replacement").await.unwrap(),
            SyscallReply::Error { message } if message == "authentication failed"
        ));
        assert!(matches!(
            client.call(Syscall::ListAgents).await.unwrap(),
            SyscallReply::Error { message } if message == "authentication required"
        ));
    }

    #[tokio::test]
    async fn revocation_waits_only_for_the_same_credential_lease() {
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let tenant = kernel.create_tenant("linearizable").await.unwrap();
        let user_a = kernel
            .register_user(&tenant, "alice", "alice@linear.test", Role::User)
            .await
            .unwrap();
        let user_b = kernel
            .register_user(&tenant, "bob", "bob@linear.test", Role::User)
            .await
            .unwrap();
        let token_a = kernel.open_session(&user_a).await.unwrap();
        let token_b = kernel.open_session(&user_b).await.unwrap();
        let identity_a = kernel
            .resolve_principal(&token_a)
            .await
            .unwrap()
            .credential
            .unwrap();
        let (_principal, in_flight) = kernel
            .acquire_credential_principal(&identity_a)
            .await
            .expect("first request admitted");

        let revoke_kernel = kernel.clone();
        let revoke_token = token_a.clone();
        let revoke = tokio::spawn(async move { revoke_kernel.revoke_session(&revoke_token).await });

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while kernel.resolve_principal(&token_a).await.is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("same-credential revocation did not close admission");
        assert!(
            !revoke.is_finished(),
            "same-credential revocation crossed an in-flight lease"
        );
        assert!(
            kernel
                .acquire_credential_principal(&identity_a)
                .await
                .is_none(),
            "closed credential admitted a post-revocation request"
        );

        // The long-running A request must not retain a global auth read lock.
        // Revoking unrelated B performs both a durable and in-memory auth write.
        assert!(tokio::time::timeout(
            std::time::Duration::from_secs(1),
            kernel.revoke_session(&token_b)
        )
        .await
        .expect("unrelated credential revocation blocked behind A")
        .unwrap());

        drop(in_flight);
        assert!(revoke.await.unwrap().unwrap());
        assert!(kernel.resolve_principal(&token_a).await.is_none());
        assert!(
            kernel
                .acquire_credential_principal(&identity_a)
                .await
                .is_none(),
            "same credential executed after revocation returned"
        );
    }

    #[tokio::test]
    async fn tls_tenant_credentials_enforce_owner_role_and_system_boundaries() {
        crate::crypto::install_default_crypto_provider();
        let (server_config, roots) = self_signed_tls();
        let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
        let tenant_a = kernel.create_tenant("tls-a").await.unwrap();
        let tenant_b = kernel.create_tenant("tls-b").await.unwrap();
        let reader = kernel
            .register_user(&tenant_a, "reader", "reader@tls.test", Role::ReadOnly)
            .await
            .unwrap();
        let key = kernel.issue_api_key(&reader, "tls-test").await.unwrap();
        let own = kernel
            .create_agent_for_tenant(
                &tenant_a,
                AgentConfig {
                    name: "tls-owned".into(),
                    task: "owned".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();
        let foreign = kernel
            .create_agent_for_tenant(
                &tenant_b,
                AgentConfig {
                    name: "tls-foreign".into(),
                    task: "foreign".into(),
                    llm_provider: "stub".into(),
                    permission_profile: "standard".into(),
                    priority: Priority::default(),
                    sandbox_config: None,
                },
            )
            .await
            .unwrap();

        let server = SyscallServer::bind_tls(kernel.clone(), "127.0.0.1:0", server_config)
            .await
            .expect("bind tls")
            .with_auth_token("system-secret");
        let addr = server.local_addr().unwrap();
        tokio::spawn(server.serve());
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = SyscallClient::connect_tls(addr, "localhost", client_config)
            .await
            .expect("connect tls");

        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Error { message } => assert_eq!(message, "authentication required"),
            other => panic!("unauthenticated TLS call was accepted: {other:?}"),
        }
        assert!(matches!(
            client.authenticate(key.clone()).await.unwrap(),
            SyscallReply::Authenticated
        ));
        assert!(matches!(
            client
                .call(Syscall::AgentInfo {
                    agent_id: own.id.to_string(),
                })
                .await
                .unwrap(),
            SyscallReply::AgentInfo { .. }
        ));
        assert_authorization_denied(
            client
                .call(Syscall::AgentInfo {
                    agent_id: foreign.id.to_string(),
                })
                .await
                .unwrap(),
        );
        assert_authorization_denied(
            client
                .call(Syscall::StoragePut {
                    agent_id: own.id.to_string(),
                    key: "forbidden".into(),
                    value: "write".into(),
                })
                .await
                .unwrap(),
        );
        assert_authorization_denied(client.call(Syscall::Metrics).await.unwrap());
        assert!(kernel.revoke_api_key(&key).await.unwrap());
        match client.call(Syscall::ListAgents).await.unwrap() {
            SyscallReply::Error { message } => assert_eq!(message, "authentication required"),
            other => panic!("revoked TLS credential retained authority: {other:?}"),
        }
    }

    #[test]
    fn syscall_wire_format_is_tagged_json() {
        // The SDK depends on this exact shape.
        let v = serde_json::to_value(Syscall::SendMessage {
            agent_id: "x".into(),
            message: "hi".into(),
        })
        .unwrap();
        assert_eq!(v["op"], "send_message");
        assert_eq!(v["agent_id"], "x");

        // Defaults fill in when the SDK omits optional fields.
        let parsed: Syscall =
            serde_json::from_str(r#"{"op":"create_agent","name":"a","task":"t"}"#).unwrap();
        match parsed {
            Syscall::CreateAgent {
                provider,
                profile,
                priority,
                ..
            } => {
                assert_eq!(provider, "stub");
                assert_eq!(profile, "standard");
                assert_eq!(priority, 3);
            }
            _ => panic!("expected CreateAgent"),
        }
    }

    #[test]
    fn syscall_debug_never_exposes_credentials_or_payload_content() {
        let auth = format!(
            "{:?}",
            Syscall::Authenticate {
                token: "super-secret-token".into(),
            }
        );
        assert!(!auth.contains("super-secret-token"));
        assert!(auth.contains("[REDACTED]"));

        let call = format!(
            "{:?}",
            Syscall::CallTool {
                agent_id: "agent".into(),
                tool: "http".into(),
                args: serde_json::json!({"authorization": "Bearer secret"}),
            }
        );
        assert!(!call.contains("Bearer secret"));

        let stream = format!(
            "{:?}",
            Syscall::SendMessageStream {
                request_id: "request".into(),
                agent_id: "agent".into(),
                message: "private prompt".into(),
            }
        );
        assert!(!stream.contains("private prompt"));

        let redacted_requests = [
            format!(
                "{:?}",
                Syscall::MemoryStore {
                    agent_id: "agent".into(),
                    content: "private memory".into(),
                    category: None,
                    options: Default::default(),
                }
            ),
            format!(
                "{:?}",
                Syscall::StoragePut {
                    agent_id: "agent".into(),
                    key: "key".into(),
                    value: "private storage value".into(),
                }
            ),
            format!(
                "{:?}",
                Syscall::LoadPackage {
                    manifest_toml: "private manifest".into(),
                }
            ),
            format!(
                "{:?}",
                Syscall::PublishPackage {
                    archive_hex: "private archive".into(),
                }
            ),
            format!(
                "{:?}",
                Syscall::FencedAgentMutation {
                    agent_id: "agent".into(),
                    proof: AgentMutationFenceProof {
                        cluster_id: "cluster".into(),
                        owner_node_id: "owner".into(),
                        authority_term: 1,
                        authority_generation: 1,
                        fencing_token: 1,
                        proof_expires_at: chrono::Utc::now(),
                    },
                    mutation: Box::new(Syscall::StoragePut {
                        agent_id: "agent".into(),
                        key: "key".into(),
                        value: "private fenced mutation".into(),
                    }),
                }
            ),
        ];
        for request in redacted_requests {
            assert!(request.contains("[REDACTED]"));
            assert!(!request.contains("private"));
        }

        let stream_event = format!(
            "{:?}",
            SyscallReply::StreamEvent {
                request_id: "request".into(),
                sequence: 0,
                event: MessageStreamEvent::Token {
                    delta: "private completion".into(),
                },
            }
        );
        assert!(!stream_event.contains("private completion"));

        let redacted_replies = [
            format!(
                "{:?}",
                SyscallReply::Message {
                    content: "private message".into(),
                    tool_calls: 0,
                    tokens: 0,
                }
            ),
            format!(
                "{:?}",
                SyscallReply::ToolResult {
                    data: serde_json::json!({"secret": "private tool result"}),
                }
            ),
            format!("{:?}", SyscallReply::Memory { facts: Vec::new() }),
            format!(
                "{:?}",
                SyscallReply::PackageArchive {
                    archive_hex: "private package archive".into(),
                }
            ),
        ];
        for reply in redacted_replies {
            assert!(reply.contains("[REDACTED]"));
            assert!(!reply.contains("private"));
        }

        let reply = format!(
            "{:?}",
            SyscallReply::StorageValue {
                value: Some("private-value".into()),
            }
        );
        assert!(!reply.contains("private-value"));
    }
}
