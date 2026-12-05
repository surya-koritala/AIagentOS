//! File checkpoints, trash and rewind for agent workspaces.
//!
//! Linux analogue: filesystem snapshots (btrfs/LVM snapshots, a `.snapshot`
//! directory) for the journal of prior file states, and the freedesktop trash
//! for deletes. The store works like an undo journal: before a changing file
//! operation runs, the prior state of every affected path is recorded; the
//! state after the operation is recorded when it returns. Rewinding to a
//! checkpoint restores every path to its state just before that step.
//!
//! The store lives under the kernel data directory (`checkpoints/`), never
//! inside an agent workspace, and no tool binding resolves into it: agent
//! filesystem tools are confined to the workspace directory capability. All
//! workspace reads and writes made here go through a `cap-std` directory
//! handle for the workspace root, so a symlink planted by an agent cannot make
//! a capture or a rewind leave the workspace.
//!
//! What is captured:
//!
//! - **File tools** (`write`, `write_bytes`, `create`, `create_dir`, `edit`,
//!   `delete`, `patch`): the exact paths the operation names, plus any missing
//!   parent directories it creates.
//! - **Commands** run in the process or container sandbox: a manifest of the
//!   whole workspace before and after the command, when the workspace is
//!   within [`CheckpointLimits::manifest_max_files`] and
//!   [`CheckpointLimits::manifest_max_bytes`]. Otherwise the step is recorded
//!   as not fully restorable.
//!
//! Content is kept in a content-addressed blob store (deduplicated by SHA-256)
//! bounded by [`CheckpointLimits::max_store_bytes`]; the oldest checkpoints
//! lose their content first. A file larger than
//! [`CheckpointLimits::max_file_bytes`] is recorded by digest only and is
//! reported as not restorable.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use cap_primitives::fs::FollowSymlinks;
use cap_std::fs::{Dir, OpenOptions};
use serde::{Deserialize, Serialize};

use crate::sandbox::SandboxManager;
use crate::{AgentId, SandboxId};

/// Directory name of the checkpoint store under the kernel data directory.
pub const CHECKPOINT_DIRECTORY: &str = "checkpoints";

const JOURNAL_VERSION: u32 = 1;
const MAX_MANIFEST_DEPTH: usize = 64;
const COPY_BUFFER_BYTES: usize = 64 * 1024;

/// Size and count bounds of the checkpoint store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointLimits {
    /// Largest file whose prior content is kept for an overwrite, edit or
    /// command. A larger file is recorded by digest and is not restorable.
    pub max_file_bytes: u64,
    /// Largest file `delete_file` moves into the trash. A larger file is
    /// still deleted, and is recorded as not restorable.
    pub max_trash_file_bytes: u64,
    /// Total bytes of kept content. When exceeded, the oldest checkpoints
    /// lose their content (and become not restorable) first.
    pub max_store_bytes: u64,
    /// Most checkpoints (steps) kept across all agents; the oldest are
    /// dropped first.
    pub max_records: usize,
    /// Most workspace entries a command manifest may contain.
    pub manifest_max_files: usize,
    /// Most total file bytes a command manifest may read.
    pub manifest_max_bytes: u64,
}

impl Default for CheckpointLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 8 * 1024 * 1024,
            max_trash_file_bytes: 64 * 1024 * 1024,
            max_store_bytes: 256 * 1024 * 1024,
            max_records: 4_096,
            manifest_max_files: 2_000,
            manifest_max_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Identifier of one checkpoint (one changing step). Ids increase in the
/// order steps were recorded and are never reused within a store.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(transparent)]
pub struct CheckpointId(pub u64);

impl std::fmt::Display for CheckpointId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, formatter)
    }
}

impl std::str::FromStr for CheckpointId {
    type Err = CheckpointError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.trim()
            .parse::<u64>()
            .map(CheckpointId)
            .map_err(|_| CheckpointError::Invalid(format!("'{text}' is not a checkpoint id")))
    }
}

/// Why a checkpoint operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointError {
    /// No such checkpoint for this agent and conversation. A checkpoint owned
    /// by another agent is reported the same way.
    #[error("checkpoint not found")]
    NotFound,
    /// The agent is running a turn; rewind when it is idle.
    #[error("the agent is running a turn; rewind when it is idle")]
    AgentBusy,
    /// The agent has no workspace to restore into.
    #[error("the agent has no workspace")]
    NoWorkspace,
    /// The request was malformed.
    #[error("invalid checkpoint request: {0}")]
    Invalid(String),
    /// The conversation could not be forked.
    #[error("conversation rewind failed: {0}")]
    Conversation(String),
    /// A store or workspace I/O failure.
    #[error("checkpoint storage error: {0}")]
    Io(String),
}

fn io_error(context: &str, error: impl std::fmt::Display) -> CheckpointError {
    CheckpointError::Io(format!("{context}: {error}"))
}

/// The state of one workspace path at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileState {
    /// Nothing exists at the path.
    Absent,
    /// A regular file.
    File {
        /// `sha256:<hex>` of the content.
        digest: String,
        /// Size in bytes.
        size: u64,
        /// Unix permission bits (`0` on platforms without them).
        mode: u32,
    },
    /// A directory.
    Directory,
    /// A symlink or special file. Never captured and never restored.
    Other,
}

impl FileState {
    fn digest(&self) -> Option<&str> {
        match self {
            Self::File { digest, .. } => Some(digest),
            _ => None,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::File { .. } => "file",
            Self::Directory => "directory",
            Self::Other => "symlink or special file",
        }
    }
}

/// One path changed by a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathChange {
    /// Workspace-relative path with `/` separators.
    pub path: String,
    /// State just before the step.
    pub before: FileState,
    /// State just after the step.
    pub after: FileState,
    /// Whether `before` can be restored (its content is kept, or it needs no
    /// content).
    pub restorable: bool,
    /// Why `before` cannot be restored, when it cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_restorable_reason: Option<String>,
}

/// What produced a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepKind {
    /// A file tool call; the affected paths were known in advance.
    FileTool,
    /// A sandboxed command; changes were found by diffing workspace manifests.
    Command,
    /// A rewind to checkpoint `to`. Rewinding to this checkpoint undoes it.
    Rewind {
        /// The checkpoint that was rewound to.
        to: CheckpointId,
    },
}

/// The durable record of one changing step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    /// Checkpoint id.
    pub id: CheckpointId,
    /// Agent whose workspace changed.
    pub agent: AgentId,
    /// Conversation the step ran in, when it ran inside a turn.
    pub conversation: Option<String>,
    /// Turn (request) id the step belongs to, when it ran inside a turn.
    pub turn: Option<String>,
    /// Position of the tool call within its turn, starting at 1.
    pub step_index: u32,
    /// Provider-assigned tool call id, when known.
    pub tool_call_id: Option<String>,
    /// Tool name, or the filesystem operation for calls made outside a turn.
    pub tool: String,
    /// What produced the checkpoint.
    pub step: StepKind,
    /// RFC 3339 UTC time the step finished.
    pub created_at: String,
    /// Every path the step changed.
    pub changes: Vec<PathChange>,
    /// False when the step may have changed files that were not captured (a
    /// command in a workspace over the manifest limits).
    pub complete: bool,
    /// Human-readable explanation when `complete` is false.
    pub note: Option<String>,
    /// Number of conversation messages before the turn's user message.
    pub conversation_messages: Option<usize>,
    /// `sha256:<hex>` of the turn's user message, used to find the turn
    /// boundary again if the stored conversation was compacted.
    pub user_message_digest: Option<String>,
}

impl StepRecord {
    /// Whether every change of this step can be undone.
    pub fn restorable(&self) -> bool {
        self.complete && self.changes.iter().all(|change| change.restorable)
    }

    /// The step's file changes in the form a run receipt records them.
    /// Directories are omitted.
    pub fn file_changes(&self) -> Vec<FileChange> {
        self.changes
            .iter()
            .filter(|change| {
                matches!(change.before, FileState::File { .. })
                    || matches!(change.after, FileState::File { .. })
            })
            .map(|change| FileChange {
                path: change.path.clone(),
                before_digest: change.before.digest().map(str::to_string),
                after_digest: change.after.digest().map(str::to_string),
            })
            .collect()
    }

    fn summary(&self) -> CheckpointSummary {
        CheckpointSummary {
            id: self.id,
            conversation: self.conversation.clone(),
            turn: self.turn.clone(),
            step_index: self.step_index,
            tool_call_id: self.tool_call_id.clone(),
            tool: self.tool.clone(),
            step: self.step.clone(),
            created_at: self.created_at.clone(),
            paths: self
                .changes
                .iter()
                .map(|change| change.path.clone())
                .collect(),
            restorable: self.restorable(),
            note: self.note.clone().or_else(|| {
                self.changes
                    .iter()
                    .find_map(|change| change.not_restorable_reason.clone())
            }),
        }
    }
}

/// One checkpoint as listed to an operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSummary {
    /// Checkpoint id; pass it to rewind.
    pub id: CheckpointId,
    /// Conversation the step ran in.
    pub conversation: Option<String>,
    /// Turn the step belongs to. Steps of one turn share this id.
    pub turn: Option<String>,
    /// Position of the tool call within its turn.
    pub step_index: u32,
    /// Provider-assigned tool call id.
    pub tool_call_id: Option<String>,
    /// Tool that made the change.
    pub tool: String,
    /// What produced the checkpoint.
    pub step: StepKind,
    /// RFC 3339 UTC time.
    pub created_at: String,
    /// Workspace-relative paths the step changed.
    pub paths: Vec<String>,
    /// Whether the step can be fully undone.
    pub restorable: bool,
    /// Why it cannot, when it cannot.
    pub note: Option<String>,
}

/// One file a tool call changed: path and content digests before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChange {
    /// Workspace-relative path.
    pub path: String,
    /// `sha256:<hex>` before the change, if the file existed.
    pub before_digest: Option<String>,
    /// `sha256:<hex>` after the change, if the file remains.
    pub after_digest: Option<String>,
}

/// How a rewind treats conflicts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindOptions {
    /// Overwrite files that were changed outside the checkpointed steps.
    pub force: bool,
    /// Report what would happen without changing anything.
    pub preview: bool,
}

/// Which state a rewind restores.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewindScope {
    /// Restore workspace files only.
    FilesOnly,
    /// Fork the conversation to the message before the turn only.
    ConversationOnly,
    /// Restore files and fork the conversation.
    #[default]
    Both,
}

/// What a rewind did with one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewindAction {
    /// The file's earlier content and mode were written back.
    Restored,
    /// A file the steps created was removed.
    Removed,
    /// A directory the steps removed was created again.
    DirectoryCreated,
    /// A directory the steps created was removed.
    DirectoryRemoved,
    /// The path already had the target state.
    Unchanged,
    /// The path was changed outside the checkpointed steps and was left
    /// untouched (no `force`).
    Conflict,
    /// The earlier state is not available and the path was left untouched.
    NotRestorable,
    /// Restoring failed with an I/O error; the path may be unchanged.
    Failed,
}

/// The outcome of a rewind for one path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindFile {
    /// Workspace-relative path.
    pub path: String,
    /// What was done.
    pub action: RewindAction,
    /// Explanation for conflicts, unrestorable paths and failures.
    pub detail: Option<String>,
}

/// The fork a conversation rewind produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationRewind {
    /// The conversation that was rewound. It is left unchanged.
    pub original: String,
    /// The new conversation holding the messages before the turn.
    pub forked: String,
    /// Messages kept in the fork.
    pub messages_kept: usize,
}

/// What a rewind did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewindReport {
    /// The checkpoint that was rewound to.
    pub to: CheckpointId,
    /// False for a preview.
    pub applied: bool,
    /// Checkpoint recording this rewind; rewind to it to undo the rewind.
    /// `None` when nothing was changed.
    pub rewind_checkpoint: Option<CheckpointId>,
    /// The steps that were undone, newest first.
    pub undone: Vec<CheckpointId>,
    /// Steps among them whose changes were not fully captured; whatever else
    /// they changed remains.
    pub incomplete_steps: Vec<CheckpointId>,
    /// Per-path outcome.
    pub files: Vec<RewindFile>,
    /// The conversation fork, when the conversation was rewound.
    pub conversation: Option<ConversationRewind>,
}

impl RewindReport {
    /// Paths left untouched because they were changed outside the
    /// checkpointed steps.
    pub fn conflicts(&self) -> Vec<&RewindFile> {
        self.with_action(RewindAction::Conflict)
    }

    /// Paths whose earlier state is not available.
    pub fn not_restorable(&self) -> Vec<&RewindFile> {
        self.with_action(RewindAction::NotRestorable)
    }

    fn with_action(&self, action: RewindAction) -> Vec<&RewindFile> {
        self.files
            .iter()
            .filter(|file| file.action == action)
            .collect()
    }

    /// Whether every path reached its target state.
    pub fn clean(&self) -> bool {
        self.incomplete_steps.is_empty()
            && self.files.iter().all(|file| {
                !matches!(
                    file.action,
                    RewindAction::Conflict | RewindAction::NotRestorable | RewindAction::Failed
                )
            })
    }
}

/// Size of the store, for operators and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointStats {
    /// Checkpoints recorded.
    pub records: usize,
    /// Distinct content blobs kept.
    pub blobs: usize,
    /// Total bytes of kept content.
    pub blob_bytes: u64,
}

// ─── Step scope ──────────────────────────────────────────────────────────────

/// Identifies the turn and tool call a file change belongs to, and collects
/// the changes it made.
///
/// The executor wraps each tool execution in [`with_step_scope`]; the resource
/// broker reads the scope when it records a checkpoint. A change made outside
/// any scope (a direct syscall or MCP call) is still checkpointed, without a
/// conversation or turn.
#[derive(Debug, Clone, Default)]
pub struct StepScope {
    /// Conversation id.
    pub conversation: Option<String>,
    /// Turn (request) id.
    pub turn: Option<String>,
    /// Position of the tool call within the turn, starting at 1.
    pub step_index: u32,
    /// Provider-assigned tool call id.
    pub tool_call_id: Option<String>,
    /// Tool name.
    pub tool: Option<String>,
    /// Number of conversation messages before the turn's user message.
    pub conversation_messages: Option<usize>,
    /// `sha256:<hex>` of the turn's user message.
    pub user_message_digest: Option<String>,
    changes: Arc<Mutex<Vec<FileChange>>>,
}

impl StepScope {
    /// The scope of one tool call within a turn.
    pub fn for_tool_call(
        conversation: impl Into<String>,
        turn: impl Into<String>,
        step_index: u32,
        tool_call_id: impl Into<String>,
        tool: impl Into<String>,
    ) -> Self {
        Self {
            conversation: Some(conversation.into()),
            turn: Some(turn.into()),
            step_index,
            tool_call_id: Some(tool_call_id.into()),
            tool: Some(tool.into()),
            ..Self::default()
        }
    }

    /// The file changes recorded under this scope so far, removed from it.
    pub fn take_changes(&self) -> Vec<FileChange> {
        std::mem::take(&mut *lock(&self.changes))
    }

    fn record(&self, changes: Vec<FileChange>) {
        lock(&self.changes).extend(changes);
    }
}

tokio::task_local! {
    static STEP_SCOPE: StepScope;
}

/// Run `future` with `scope` as the checkpoint scope of every file change it
/// makes through the resource broker.
pub async fn with_step_scope<F: std::future::Future>(scope: StepScope, future: F) -> F::Output {
    STEP_SCOPE.scope(scope, future).await
}

fn current_scope() -> Option<StepScope> {
    STEP_SCOPE.try_with(Clone::clone).ok()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ─── Store ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, Default)]
struct BlobInfo {
    size: u64,
    /// Checkpoint changes that need this content.
    refs: usize,
    /// In-flight captures that staged this content and have not committed.
    pins: usize,
}

#[derive(Default)]
struct StoreState {
    records: BTreeMap<u64, StepRecord>,
    next_id: u64,
    blobs: HashMap<String, BlobInfo>,
    blob_bytes: u64,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    version: u32,
    /// Highest checkpoint id ever assigned in this journal.
    high_water: u64,
    records: Vec<StepRecord>,
}

/// The checkpoint store: a journal of step records per agent and a
/// content-addressed blob store shared by all of them.
pub struct CheckpointStore {
    root: PathBuf,
    ephemeral: bool,
    limits: Mutex<CheckpointLimits>,
    state: Mutex<StoreState>,
}

impl std::fmt::Debug for CheckpointStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CheckpointStore")
            .field("ephemeral", &self.ephemeral)
            .finish_non_exhaustive()
    }
}

impl Drop for CheckpointStore {
    fn drop(&mut self) {
        if self.ephemeral {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn hex_digest(context: ring::digest::Context) -> String {
    use std::fmt::Write as _;
    let digest = context.finish();
    let mut text = String::with_capacity(7 + digest.as_ref().len() * 2);
    text.push_str("sha256:");
    for byte in digest.as_ref() {
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

fn valid_digest(digest: &str) -> Option<&str> {
    let hex = digest.strip_prefix("sha256:")?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then_some(hex)
}

#[cfg(unix)]
fn mode_of(metadata: &cap_std::fs::Metadata) -> u32 {
    use cap_std::fs::PermissionsExt;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(_metadata: &cap_std::fs::Metadata) -> u32 {
    0
}

fn read_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true)._cap_fs_ext_follow(FollowSymlinks::No);
    options
}

/// Content kept for a path's prior state.
enum Kept {
    /// The state needs no content (absent, directory).
    NotNeeded,
    /// Staged in the blob store and pinned.
    Blob,
    /// Held in memory until it is known whether the path changed.
    Memory(Vec<u8>),
    /// Not kept; the reason is reported if the path changes.
    No(&'static str),
}

struct Before {
    path: String,
    state: FileState,
    kept: Kept,
    /// Modification time, for the manifest fast path.
    modified: Option<std::time::SystemTime>,
}

enum CaptureKind {
    /// Explicit paths named by a file operation.
    Paths,
    /// A whole-workspace manifest taken before a command.
    Manifest,
}

/// The prior state captured before a changing operation, waiting for the
/// operation to finish. Dropping it without committing releases what it
/// staged.
pub struct PendingCapture {
    store: Arc<CheckpointStore>,
    workspace: Dir,
    before: Vec<Before>,
    kind: CaptureKind,
    /// Set when the capture could not cover everything the step may change.
    incomplete: Option<String>,
}

impl Drop for PendingCapture {
    fn drop(&mut self) {
        let staged: Vec<String> = self
            .before
            .iter()
            .filter(|before| matches!(before.kept, Kept::Blob))
            .filter_map(|before| before.state.digest().map(str::to_string))
            .collect();
        if !staged.is_empty() {
            let mut state = lock(&self.store.state);
            for digest in staged {
                self.store.unpin(&mut state, &digest);
            }
        }
    }
}

/// Who made a step, recorded with its checkpoint.
#[derive(Debug, Clone)]
pub struct StepMeta {
    /// Agent whose workspace changed.
    pub agent: AgentId,
    /// Turn context, when the step ran inside one.
    pub scope: Option<StepScope>,
    /// Fallback tool name when the scope names none.
    pub operation: String,
    /// What produced the step.
    pub step: StepKind,
}

/// Split a workspace-relative path into validated components.
fn relative_components(path: &str) -> Option<Vec<&str>> {
    let mut components = Vec::new();
    for component in path.split(['/', '\\']) {
        match component {
            "" | "." => {}
            ".." => return None,
            other => components.push(other),
        }
    }
    (!components.is_empty()).then_some(components)
}

/// Run a removal, retrying briefly while Windows reports the entry as busy.
///
/// On Windows a file that was just deleted stays pending until every handle to
/// it closes (an indexer or antivirus scan can hold one), so removing it again
/// or removing its parent directory right afterwards can fail with a sharing
/// violation (32) or "directory not empty" (145). Those clear within moments.
/// Every other error, and every error elsewhere, is returned at once.
fn retry_transient_removal(mut remove: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        const ATTEMPTS: u32 = 50;
        let mut attempt = 1;
        loop {
            match remove() {
                Err(error)
                    if attempt < ATTEMPTS && matches!(error.raw_os_error(), Some(32 | 145)) =>
                {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                result => return result,
            }
        }
    }
    #[cfg(not(windows))]
    {
        remove()
    }
}

fn depth(path: &str) -> usize {
    path.split('/').count()
}

impl CheckpointStore {
    /// Open (or create) a persistent store rooted at `root`.
    pub fn open(
        root: impl Into<PathBuf>,
        limits: CheckpointLimits,
    ) -> Result<Arc<Self>, CheckpointError> {
        Self::open_inner(root.into(), limits, false)
    }

    /// Create a store in a private temporary directory that is removed when
    /// the store is dropped. Used by in-memory kernels.
    pub fn ephemeral(limits: CheckpointLimits) -> Result<Arc<Self>, CheckpointError> {
        let root = std::env::temp_dir()
            .join("starlings-checkpoints")
            .join(uuid::Uuid::new_v4().to_string());
        Self::open_inner(root, limits, true)
    }

    fn open_inner(
        root: PathBuf,
        limits: CheckpointLimits,
        ephemeral: bool,
    ) -> Result<Arc<Self>, CheckpointError> {
        // Nothing is created on disk until the first checkpoint is written,
        // so a kernel that never changes a file leaves its data directory
        // exactly as it found it.
        let store = Self {
            root,
            ephemeral,
            limits: Mutex::new(limits),
            state: Mutex::new(StoreState::default()),
        };
        store.load()?;
        Ok(Arc::new(store))
    }

    /// The store's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Current limits.
    pub fn limits(&self) -> CheckpointLimits {
        *lock(&self.limits)
    }

    /// Replace the limits and apply them (evicting if the store is now over).
    pub fn set_limits(&self, limits: CheckpointLimits) {
        *lock(&self.limits) = limits;
        let mut state = lock(&self.state);
        let dirty = self.enforce_limits(&mut state);
        self.persist(&state, &dirty);
    }

    /// Record and blob counts.
    pub fn stats(&self) -> CheckpointStats {
        let state = lock(&self.state);
        CheckpointStats {
            records: state.records.len(),
            blobs: state.blobs.len(),
            blob_bytes: state.blob_bytes,
        }
    }

    fn blob_path(&self, digest: &str) -> Option<PathBuf> {
        let hex = valid_digest(digest)?;
        Some(self.root.join("blobs").join(&hex[..2]).join(hex))
    }

    fn journal_path(&self, agent: AgentId) -> PathBuf {
        self.root.join("journal").join(format!("{agent}.json"))
    }

    fn load(&self) -> Result<(), CheckpointError> {
        let mut state = lock(&self.state);
        // Leftovers of an interrupted capture.
        if let Ok(entries) = std::fs::read_dir(self.root.join("tmp")) {
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        let mut high_water = 0;
        let entries = match std::fs::read_dir(self.root.join("journal")) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(io_error("read checkpoint journal", error)),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            let bytes =
                std::fs::read(&path).map_err(|error| io_error("read checkpoint journal", error))?;
            let journal: Journal = serde_json::from_slice(&bytes)
                .map_err(|error| io_error("parse checkpoint journal", error))?;
            if journal.version != JOURNAL_VERSION {
                return Err(CheckpointError::Io(format!(
                    "unsupported checkpoint journal version {}",
                    journal.version
                )));
            }
            high_water = high_water.max(journal.high_water);
            for record in journal.records {
                high_water = high_water.max(record.id.0);
                state.records.insert(record.id.0, record);
            }
        }
        state.next_id = high_water + 1;
        // Index the blobs on disk, then count the references records hold.
        if let Ok(shards) = std::fs::read_dir(self.root.join("blobs")) {
            for shard in shards.flatten() {
                let Ok(blobs) = std::fs::read_dir(shard.path()) else {
                    continue;
                };
                for blob in blobs.flatten() {
                    let name = blob.file_name();
                    let Some(name) = name.to_str() else { continue };
                    let digest = format!("sha256:{name}");
                    if valid_digest(&digest).is_none() {
                        continue;
                    }
                    let size = blob.metadata().map(|metadata| metadata.len()).unwrap_or(0);
                    state.blob_bytes += size;
                    state.blobs.insert(
                        digest,
                        BlobInfo {
                            size,
                            refs: 0,
                            pins: 0,
                        },
                    );
                }
            }
        }
        let mut missing = Vec::new();
        for record in state.records.values() {
            for change in &record.changes {
                if let (true, Some(digest)) = (change.restorable, change.before.digest()) {
                    missing.push((record.id.0, change.path.clone(), digest.to_string()));
                }
            }
        }
        let mut dirty = BTreeSet::new();
        for (id, path, digest) in missing {
            if let Some(blob) = state.blobs.get_mut(&digest) {
                blob.refs += 1;
                continue;
            }
            // The content is gone (the store was damaged or trimmed by hand):
            // say so rather than fail at rewind time.
            if let Some(record) = state.records.get_mut(&id) {
                dirty.insert(record.agent);
                for change in record
                    .changes
                    .iter_mut()
                    .filter(|change| change.path == path)
                {
                    change.restorable = false;
                    change.not_restorable_reason =
                        Some("the kept content is missing from the checkpoint store".into());
                }
            }
        }
        // Content no record needs (an interrupted capture).
        let orphans: Vec<String> = state
            .blobs
            .iter()
            .filter(|(_, blob)| blob.refs == 0)
            .map(|(digest, _)| digest.clone())
            .collect();
        for digest in orphans {
            self.remove_blob(&mut state, &digest);
        }
        dirty.extend(self.enforce_limits(&mut state));
        self.persist(&state, &dirty);
        Ok(())
    }

    fn remove_blob(&self, state: &mut StoreState, digest: &str) {
        if let Some(blob) = state.blobs.remove(digest) {
            state.blob_bytes = state.blob_bytes.saturating_sub(blob.size);
            if let Some(path) = self.blob_path(digest) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn unpin(&self, state: &mut StoreState, digest: &str) {
        let unused = state.blobs.get_mut(digest).is_some_and(|blob| {
            blob.pins = blob.pins.saturating_sub(1);
            blob.pins == 0 && blob.refs == 0
        });
        if unused {
            self.remove_blob(state, digest);
        }
    }

    fn release(&self, state: &mut StoreState, digest: &str) {
        let unused = state.blobs.get_mut(digest).is_some_and(|blob| {
            blob.refs = blob.refs.saturating_sub(1);
            blob.pins == 0 && blob.refs == 0
        });
        if unused {
            self.remove_blob(state, digest);
        }
    }

    /// Move a fully written temporary file into the blob store under its
    /// digest and pin it. An identical blob already present is reused.
    fn adopt(&self, temporary: &Path, digest: &str, size: u64) -> std::io::Result<()> {
        let destination = self
            .blob_path(digest)
            .ok_or_else(|| std::io::Error::other("invalid content digest"))?;
        let mut state = lock(&self.state);
        if let Some(blob) = state.blobs.get_mut(digest) {
            blob.pins += 1;
            drop(state);
            let _ = std::fs::remove_file(temporary);
            return Ok(());
        }
        if let Some(parent) = destination.parent() {
            create_private_dir(parent)?;
        }
        std::fs::rename(temporary, &destination)?;
        state.blobs.insert(
            digest.to_string(),
            BlobInfo {
                size,
                refs: 0,
                pins: 1,
            },
        );
        state.blob_bytes += size;
        Ok(())
    }

    /// A fresh path in the store's scratch directory. Creates the store's
    /// directories on first use; a failure surfaces when the path is opened.
    fn temporary_path(&self) -> PathBuf {
        for directory in ["blobs", "journal", "tmp"] {
            let _ = create_private_dir(&self.root.join(directory));
        }
        self.root.join("tmp").join(uuid::Uuid::new_v4().to_string())
    }

    /// Store `bytes` as a pinned blob.
    fn put_bytes(&self, bytes: &[u8], digest: &str) -> std::io::Result<()> {
        let temporary = self.temporary_path();
        let result = (|| {
            let mut file = create_private_file(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        self.adopt(&temporary, digest, bytes.len() as u64)
    }

    /// Read the state of `relative` under `workspace`.
    ///
    /// `keep` decides what happens to a regular file's content: `None` hashes
    /// it only; `Some((limit, to_memory))` keeps it when it is at most `limit`
    /// bytes, in memory or as a pinned blob.
    fn probe(
        &self,
        workspace: &Dir,
        relative: &str,
        keep: Option<(u64, bool)>,
    ) -> (FileState, Kept, Option<std::time::SystemTime>) {
        let metadata = match workspace.symlink_metadata(relative) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return (FileState::Absent, Kept::NotNeeded, None)
            }
            // A path under a non-directory does not exist either.
            Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => {
                return (FileState::Absent, Kept::NotNeeded, None)
            }
            Err(_) => {
                return (
                    FileState::Other,
                    Kept::No("the path could not be read"),
                    None,
                )
            }
        };
        if metadata.file_type().is_symlink() {
            return (
                FileState::Other,
                Kept::No("symlinks are not captured"),
                None,
            );
        }
        if metadata.is_dir() {
            return (FileState::Directory, Kept::NotNeeded, None);
        }
        if !metadata.is_file() {
            return (
                FileState::Other,
                Kept::No("special files are not captured"),
                None,
            );
        }
        let modified = metadata.modified().ok().map(|time| time.into_std());
        let mode = mode_of(&metadata);
        let wanted = keep.filter(|(limit, _)| metadata.len() <= *limit);
        let unreadable = || {
            (
                FileState::Other,
                Kept::No("the file could not be read"),
                None,
            )
        };
        let Ok(mut file) = workspace.open_with(relative, &read_options()) else {
            return unreadable();
        };
        let mut context = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
        let mut size = 0_u64;
        let mut memory = Vec::new();
        let temporary = matches!(wanted, Some((_, false))).then(|| self.temporary_path());
        let mut sink = match &temporary {
            Some(path) => match create_private_file(path) {
                Ok(file) => Some(file),
                Err(_) => return unreadable(),
            },
            None => None,
        };
        let mut kept = wanted.is_some();
        loop {
            let read = match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    if let Some(path) = &temporary {
                        let _ = std::fs::remove_file(path);
                    }
                    return unreadable();
                }
            };
            context.update(&buffer[..read]);
            size += read as u64;
            if let Some((limit, to_memory)) = wanted {
                if size > limit {
                    // The file grew past the cap while it was being read.
                    kept = false;
                    memory = Vec::new();
                } else if kept && to_memory {
                    memory.extend_from_slice(&buffer[..read]);
                } else if kept {
                    if let Some(sink) = sink.as_mut() {
                        if sink.write_all(&buffer[..read]).is_err() {
                            kept = false;
                        }
                    }
                }
            }
        }
        let digest = hex_digest(context);
        let state = FileState::File {
            digest: digest.clone(),
            size,
            mode,
        };
        let kept = match (keep, wanted, kept) {
            (None, _, _) => Kept::NotNeeded,
            (Some(_), Some((_, true)), true) => Kept::Memory(memory),
            (Some(_), Some((_, false)), true) => {
                let stored = sink.take().is_some_and(|sink| sink.sync_all().is_ok())
                    && temporary
                        .as_ref()
                        .is_some_and(|path| self.adopt(path, &digest, size).is_ok());
                if stored {
                    Kept::Blob
                } else {
                    Kept::No("the checkpoint store could not keep the content")
                }
            }
            _ => Kept::No("the file is larger than the checkpoint size cap"),
        };
        if !matches!(kept, Kept::Blob) {
            if let Some(path) = &temporary {
                let _ = std::fs::remove_file(path);
            }
        }
        (state, kept, modified)
    }

    fn open_workspace(workspace: &Path) -> Result<Dir, CheckpointError> {
        Dir::open_ambient_dir(workspace, cap_std::ambient_authority())
            .map_err(|error| io_error("open workspace", error))
    }

    /// Capture the state of `paths` (workspace-relative) before a file
    /// operation changes them. Missing parent directories are captured too,
    /// so directories the operation creates can be removed again. `trash`
    /// selects the larger size cap used for deletes.
    pub fn begin_paths(
        self: &Arc<Self>,
        workspace: &Path,
        paths: &[String],
        trash: bool,
    ) -> Result<PendingCapture, CheckpointError> {
        let workspace = Self::open_workspace(workspace)?;
        Ok(self.capture_paths(workspace, paths, trash))
    }

    fn capture_paths(
        self: &Arc<Self>,
        workspace: Dir,
        paths: &[String],
        trash: bool,
    ) -> PendingCapture {
        let limits = self.limits();
        let cap = if trash {
            limits.max_trash_file_bytes
        } else {
            limits.max_file_bytes
        };
        let mut leaves = BTreeSet::new();
        let mut ancestors = BTreeSet::new();
        for path in paths {
            let Some(components) = relative_components(path) else {
                continue;
            };
            for end in 1..components.len() {
                ancestors.insert(components[..end].join("/"));
            }
            leaves.insert(components.join("/"));
        }
        let mut before = Vec::new();
        for path in &leaves {
            let (state, kept, modified) = self.probe(&workspace, path, Some((cap, false)));
            before.push(Before {
                path: path.clone(),
                state,
                kept,
                modified,
            });
        }
        // A parent directory matters only when the operation creates it.
        for path in ancestors.difference(&leaves) {
            let (state, kept, modified) = self.probe(&workspace, path, None);
            if state == FileState::Absent {
                before.push(Before {
                    path: path.clone(),
                    state,
                    kept,
                    modified,
                });
            }
        }
        PendingCapture {
            store: Arc::clone(self),
            workspace,
            before,
            kind: CaptureKind::Paths,
            incomplete: None,
        }
    }

    /// Walk the workspace. `keep` holds content in memory for files within
    /// the per-file cap; `previous` lets an unchanged file (same size and
    /// modification time) reuse its earlier digest instead of being re-read.
    fn manifest(
        &self,
        workspace: &Dir,
        keep: bool,
        previous: Option<&HashMap<&str, &Before>>,
    ) -> Result<Vec<Before>, String> {
        let limits = self.limits();
        let mut entries = Vec::new();
        let mut bytes = 0_u64;
        let mut pending = vec![(String::new(), 0_usize)];
        while let Some((directory, level)) = pending.pop() {
            let listing = if directory.is_empty() {
                workspace.entries()
            } else {
                workspace.read_dir(&directory)
            };
            let Ok(listing) = listing else {
                return Err(format!("directory '{directory}' could not be listed"));
            };
            for entry in listing {
                let Ok(entry) = entry else {
                    return Err(format!("directory '{directory}' could not be listed"));
                };
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    return Err("the workspace holds a non-UTF-8 file name".into());
                };
                let path = if directory.is_empty() {
                    name.to_string()
                } else {
                    format!("{directory}/{name}")
                };
                if entries.len() >= limits.manifest_max_files {
                    return Err(format!(
                        "the workspace holds more than {} entries",
                        limits.manifest_max_files
                    ));
                }
                let Ok(metadata) = workspace.symlink_metadata(&path) else {
                    // Removed while walking.
                    continue;
                };
                if metadata.is_dir() && !metadata.file_type().is_symlink() {
                    if level + 1 >= MAX_MANIFEST_DEPTH {
                        return Err(format!(
                            "the workspace is nested deeper than {MAX_MANIFEST_DEPTH} directories"
                        ));
                    }
                    entries.push(Before {
                        path: path.clone(),
                        state: FileState::Directory,
                        kept: Kept::NotNeeded,
                        modified: None,
                    });
                    pending.push((path, level + 1));
                    continue;
                }
                if metadata.is_file() && !metadata.file_type().is_symlink() {
                    bytes = bytes.saturating_add(metadata.len());
                    if bytes > limits.manifest_max_bytes {
                        return Err(format!(
                            "the workspace holds more than {} bytes of files",
                            limits.manifest_max_bytes
                        ));
                    }
                    let modified = metadata.modified().ok().map(|time| time.into_std());
                    let unchanged = previous.and_then(|previous| {
                        let earlier = previous.get(path.as_str())?;
                        match &earlier.state {
                            FileState::File { size, mode, .. }
                                if *size == metadata.len()
                                    && *mode == mode_of(&metadata)
                                    && earlier.modified.is_some()
                                    && earlier.modified == modified =>
                            {
                                Some(earlier.state.clone())
                            }
                            _ => None,
                        }
                    });
                    if let Some(state) = unchanged {
                        entries.push(Before {
                            path,
                            state,
                            kept: Kept::NotNeeded,
                            modified,
                        });
                        continue;
                    }
                }
                let (state, kept, modified) = self.probe(
                    workspace,
                    &path,
                    keep.then_some((limits.max_file_bytes, true)),
                );
                entries.push(Before {
                    path,
                    state,
                    kept,
                    modified,
                });
            }
        }
        Ok(entries)
    }

    /// Capture a manifest of the whole workspace before a command runs. A
    /// workspace over the manifest limits yields a capture that records the
    /// step as not fully restorable.
    pub fn begin_manifest(
        self: &Arc<Self>,
        workspace: &Path,
    ) -> Result<PendingCapture, CheckpointError> {
        let workspace = Self::open_workspace(workspace)?;
        let (before, incomplete) = match self.manifest(&workspace, true, None) {
            Ok(before) => (before, None),
            Err(reason) => (
                Vec::new(),
                Some(format!(
                    "{reason}; files changed by this command were not captured"
                )),
            ),
        };
        Ok(PendingCapture {
            store: Arc::clone(self),
            workspace,
            before,
            kind: CaptureKind::Manifest,
            incomplete,
        })
    }

    /// Finish a capture after its operation returned: read the state of every
    /// captured path again and record a checkpoint for those that changed.
    /// Returns `None` when nothing changed.
    pub fn commit(
        self: &Arc<Self>,
        mut pending: PendingCapture,
        meta: StepMeta,
    ) -> Option<StepRecord> {
        let mut before = std::mem::take(&mut pending.before);
        let mut incomplete = pending.incomplete.take();
        let mut after: HashMap<String, FileState> = HashMap::new();
        match pending.kind {
            CaptureKind::Paths => {
                for entry in &before {
                    let (state, _, _) = self.probe(&pending.workspace, &entry.path, None);
                    after.insert(entry.path.clone(), state);
                }
            }
            CaptureKind::Manifest if incomplete.is_none() => {
                let previous: HashMap<&str, &Before> = before
                    .iter()
                    .map(|entry| (entry.path.as_str(), entry))
                    .collect();
                match self.manifest(&pending.workspace, false, Some(&previous)) {
                    Ok(entries) => {
                        for entry in entries {
                            after.insert(entry.path, entry.state);
                        }
                    }
                    Err(reason) => {
                        incomplete = Some(format!(
                            "{reason} after the command; files it changed were not captured"
                        ));
                    }
                }
                if incomplete.is_none() {
                    // Paths the command created.
                    let known: BTreeSet<&str> =
                        before.iter().map(|entry| entry.path.as_str()).collect();
                    let created: Vec<String> = after
                        .keys()
                        .filter(|path| !known.contains(path.as_str()))
                        .cloned()
                        .collect();
                    for path in created {
                        before.push(Before {
                            path,
                            state: FileState::Absent,
                            kept: Kept::NotNeeded,
                            modified: None,
                        });
                    }
                }
            }
            CaptureKind::Manifest => {}
        }

        let mut changes = Vec::new();
        let mut state = lock(&self.state);
        if incomplete.is_none() {
            for entry in before {
                let now = after.remove(&entry.path).unwrap_or(FileState::Absent);
                if now == entry.state {
                    if matches!(entry.kept, Kept::Blob) {
                        if let Some(digest) = entry.state.digest() {
                            self.unpin(&mut state, digest);
                        }
                    }
                    continue;
                }
                let (restorable, reason) = match entry.kept {
                    Kept::NotNeeded => match entry.state {
                        FileState::Absent | FileState::Directory => (true, None),
                        _ => (false, Some("the content was not kept".to_string())),
                    },
                    Kept::Blob => {
                        let digest = entry.state.digest().unwrap_or_default().to_string();
                        if let Some(blob) = state.blobs.get_mut(&digest) {
                            blob.refs += 1;
                            blob.pins = blob.pins.saturating_sub(1);
                        }
                        (true, None)
                    }
                    Kept::Memory(bytes) => {
                        let digest = entry.state.digest().unwrap_or_default().to_string();
                        drop(state);
                        let stored = self.put_bytes(&bytes, &digest);
                        state = lock(&self.state);
                        match stored {
                            Ok(()) => {
                                if let Some(blob) = state.blobs.get_mut(&digest) {
                                    blob.refs += 1;
                                    blob.pins = blob.pins.saturating_sub(1);
                                }
                                (true, None)
                            }
                            Err(_) => (
                                false,
                                Some("the checkpoint store could not keep the content".to_string()),
                            ),
                        }
                    }
                    Kept::No(reason) => (false, Some(reason.to_string())),
                };
                changes.push(PathChange {
                    path: entry.path,
                    before: entry.state,
                    after: now,
                    restorable,
                    not_restorable_reason: reason,
                });
            }
        } else {
            for entry in before {
                if matches!(entry.kept, Kept::Blob) {
                    if let Some(digest) = entry.state.digest() {
                        self.unpin(&mut state, digest);
                    }
                }
            }
        }
        if changes.is_empty() && incomplete.is_none() {
            return None;
        }
        changes.sort_by(|left, right| left.path.cmp(&right.path));
        let id = state.next_id;
        state.next_id += 1;
        let scope = meta.scope.unwrap_or_default();
        let record = StepRecord {
            id: CheckpointId(id),
            agent: meta.agent,
            conversation: scope.conversation.clone(),
            turn: scope.turn.clone(),
            step_index: scope.step_index,
            tool_call_id: scope.tool_call_id.clone(),
            tool: scope.tool.clone().unwrap_or(meta.operation),
            step: meta.step,
            created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            changes,
            complete: incomplete.is_none(),
            note: incomplete,
            conversation_messages: scope.conversation_messages,
            user_message_digest: scope.user_message_digest.clone(),
        };
        state.records.insert(id, record.clone());
        let mut dirty = self.enforce_limits(&mut state);
        dirty.insert(record.agent);
        self.persist(&state, &dirty);
        // Eviction may already have trimmed the record just written.
        Some(state.records.get(&id).cloned().unwrap_or(record))
    }

    /// Apply the record and byte limits, oldest first. Returns the agents
    /// whose journals changed.
    fn enforce_limits(&self, state: &mut StoreState) -> BTreeSet<AgentId> {
        let limits = self.limits();
        let mut dirty = BTreeSet::new();
        while state.records.len() > limits.max_records.max(1) {
            let Some((_, record)) = state.records.pop_first() else {
                break;
            };
            dirty.insert(record.agent);
            for change in &record.changes {
                if let (true, Some(digest)) = (change.restorable, change.before.digest()) {
                    self.release(state, digest);
                }
            }
        }
        while state.blob_bytes > limits.max_store_bytes {
            let Some(id) = state
                .records
                .values()
                .find(|record| {
                    record
                        .changes
                        .iter()
                        .any(|change| change.restorable && change.before.digest().is_some())
                })
                .map(|record| record.id.0)
            else {
                break;
            };
            let mut released = Vec::new();
            if let Some(record) = state.records.get_mut(&id) {
                dirty.insert(record.agent);
                for change in &mut record.changes {
                    if let (true, Some(digest)) = (change.restorable, change.before.digest()) {
                        released.push(digest.to_string());
                        change.restorable = false;
                        change.not_restorable_reason = Some(
                            "the kept content was evicted to stay within the checkpoint store size limit"
                                .into(),
                        );
                    }
                }
            }
            for digest in released {
                self.release(state, &digest);
            }
        }
        dirty
    }

    /// Write the journals of `agents`. Failures are logged: a checkpoint that
    /// could not be persisted still serves the running kernel.
    fn persist(&self, state: &StoreState, agents: &BTreeSet<AgentId>) {
        for agent in agents {
            let records: Vec<StepRecord> = state
                .records
                .values()
                .filter(|record| record.agent == *agent)
                .cloned()
                .collect();
            let path = self.journal_path(*agent);
            let journal = Journal {
                version: JOURNAL_VERSION,
                high_water: state.next_id.saturating_sub(1),
                records,
            };
            let temporary = self.temporary_path();
            let result = (|| {
                let bytes = serde_json::to_vec(&journal).map_err(std::io::Error::other)?;
                let mut file = create_private_file(&temporary)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                std::fs::rename(&temporary, &path)
            })();
            if let Err(error) = result {
                let _ = std::fs::remove_file(&temporary);
                tracing::error!(
                    target: "starlings::checkpoints",
                    agent_id = %agent,
                    %error,
                    "checkpoint journal could not be written"
                );
            }
        }
    }

    /// Checkpoints of `agent`, oldest first; restricted to `conversation`
    /// when one is given.
    pub fn list(&self, agent: AgentId, conversation: Option<&str>) -> Vec<CheckpointSummary> {
        lock(&self.state)
            .records
            .values()
            .filter(|record| Self::owned(record, agent, conversation))
            .map(StepRecord::summary)
            .collect()
    }

    /// The full record of one of `agent`'s checkpoints.
    pub fn get(&self, agent: AgentId, id: CheckpointId) -> Option<StepRecord> {
        lock(&self.state)
            .records
            .get(&id.0)
            .filter(|record| record.agent == agent)
            .cloned()
    }

    fn owned(record: &StepRecord, agent: AgentId, conversation: Option<&str>) -> bool {
        record.agent == agent
            && conversation
                .is_none_or(|conversation| record.conversation.as_deref() == Some(conversation))
    }

    /// Drop every checkpoint of `agent` and the content only they needed.
    pub fn purge_agent(&self, agent: AgentId) {
        let mut state = lock(&self.state);
        let ids: Vec<u64> = state
            .records
            .values()
            .filter(|record| record.agent == agent)
            .map(|record| record.id.0)
            .collect();
        for id in ids {
            if let Some(record) = state.records.remove(&id) {
                for change in &record.changes {
                    if let (true, Some(digest)) = (change.restorable, change.before.digest()) {
                        self.release(&mut state, digest);
                    }
                }
            }
        }
        let _ = std::fs::remove_file(self.journal_path(agent));
    }

    /// Restore `workspace` to its state just before checkpoint `to`, undoing
    /// that step and every later step of the same agent (and conversation,
    /// when one is given) in reverse order.
    ///
    /// A path whose current content is not what the latest of those steps
    /// left behind was changed by someone else: it is reported as a conflict
    /// and left untouched unless `options.force` is set. The rewind is itself
    /// recorded as a checkpoint, so rewinding to
    /// [`RewindReport::rewind_checkpoint`] undoes it.
    pub fn rewind(
        self: &Arc<Self>,
        workspace: &Path,
        agent: AgentId,
        conversation: Option<&str>,
        to: CheckpointId,
        options: RewindOptions,
    ) -> Result<RewindReport, CheckpointError> {
        let records: Vec<StepRecord> = {
            let state = lock(&self.state);
            if !state
                .records
                .get(&to.0)
                .is_some_and(|record| Self::owned(record, agent, conversation))
            {
                return Err(CheckpointError::NotFound);
            }
            state
                .records
                .range(to.0..)
                .map(|(_, record)| record)
                .filter(|record| Self::owned(record, agent, conversation))
                .cloned()
                .collect()
        };
        struct Plan {
            target: FileState,
            restorable: bool,
            reason: Option<String>,
            expected: FileState,
        }
        let mut plan: BTreeMap<String, Plan> = BTreeMap::new();
        for record in &records {
            for change in &record.changes {
                plan.entry(change.path.clone())
                    .and_modify(|entry| entry.expected = change.after.clone())
                    .or_insert_with(|| Plan {
                        target: change.before.clone(),
                        restorable: change.restorable,
                        reason: change.not_restorable_reason.clone(),
                        expected: change.after.clone(),
                    });
            }
        }
        let directory = Self::open_workspace(workspace)?;
        let mut files = Vec::new();
        let mut apply: Vec<(String, FileState, FileState)> = Vec::new();
        for (path, entry) in &plan {
            let (current, _, _) = self.probe(&directory, path, None);
            let mut outcome = |action, detail: Option<String>| {
                files.push(RewindFile {
                    path: path.clone(),
                    action,
                    detail,
                })
            };
            if current == entry.target {
                outcome(RewindAction::Unchanged, None);
            } else if current != entry.expected && !options.force {
                outcome(
                    RewindAction::Conflict,
                    Some(format!(
                        "changed outside the checkpointed steps (now {}); left untouched",
                        current.label()
                    )),
                );
            } else if !entry.restorable || entry.target == FileState::Other {
                outcome(
                    RewindAction::NotRestorable,
                    Some(
                        entry
                            .reason
                            .clone()
                            .unwrap_or_else(|| "the earlier state was not captured".to_string()),
                    ),
                );
            } else if current == FileState::Other
                || matches!(
                    (&current, &entry.target),
                    (FileState::Directory, FileState::File { .. })
                        | (FileState::File { .. }, FileState::Directory)
                )
            {
                outcome(
                    RewindAction::NotRestorable,
                    Some(format!(
                        "the path is now a {} and is not replaced",
                        current.label()
                    )),
                );
            } else {
                apply.push((path.clone(), current, entry.target.clone()));
            }
        }
        let undone: Vec<CheckpointId> = records.iter().rev().map(|record| record.id).collect();
        let incomplete_steps: Vec<CheckpointId> = records
            .iter()
            .filter(|record| !record.complete)
            .map(|record| record.id)
            .collect();
        if options.preview {
            for (path, current, target) in apply {
                files.push(RewindFile {
                    path,
                    action: planned_action(&current, &target),
                    detail: None,
                });
            }
            files.sort_by(|left, right| left.path.cmp(&right.path));
            return Ok(RewindReport {
                to,
                applied: false,
                rewind_checkpoint: None,
                undone,
                incomplete_steps,
                files,
                conversation: None,
            });
        }

        // Checkpoint the rewind itself so it can be undone.
        let paths: Vec<String> = apply.iter().map(|(path, _, _)| path.clone()).collect();
        let pending = self.capture_paths(
            directory
                .try_clone()
                .map_err(|error| io_error("open workspace", error))?,
            &paths,
            true,
        );
        // Directories first (shallowest first), then files, then directory
        // removals (deepest first).
        apply.sort_by_key(|(path, _, target)| match target {
            FileState::Directory => (0, depth(path) as i64),
            FileState::Absent => (2, -(depth(path) as i64)),
            _ => (1, 0),
        });
        for (path, current, target) in apply {
            let action = planned_action(&current, &target);
            let result = match &target {
                FileState::Directory => directory.create_dir_all(&path),
                FileState::Absent if current == FileState::Directory => {
                    retry_transient_removal(|| directory.remove_dir(&path))
                }
                FileState::Absent => retry_transient_removal(|| directory.remove_file(&path)),
                FileState::File { digest, mode, .. } => {
                    self.restore_file(&directory, &path, digest, *mode)
                }
                FileState::Other => Err(std::io::Error::other("not restorable")),
            };
            match result {
                Ok(()) => files.push(RewindFile {
                    path,
                    action,
                    detail: None,
                }),
                Err(error) => files.push(RewindFile {
                    path,
                    action: RewindAction::Failed,
                    detail: Some(error.to_string()),
                }),
            }
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        let rewind_checkpoint = self
            .commit(
                pending,
                StepMeta {
                    agent,
                    scope: Some(StepScope {
                        conversation: conversation.map(str::to_string),
                        ..StepScope::default()
                    }),
                    operation: "rewind".into(),
                    step: StepKind::Rewind { to },
                },
            )
            .map(|record| record.id);
        Ok(RewindReport {
            to,
            applied: true,
            rewind_checkpoint,
            undone,
            incomplete_steps,
            files,
            conversation: None,
        })
    }

    /// Write blob `digest` to `path` atomically with permission bits `mode`.
    fn restore_file(
        &self,
        workspace: &Dir,
        path: &str,
        digest: &str,
        mode: u32,
    ) -> std::io::Result<()> {
        let blob = self
            .blob_path(digest)
            .ok_or_else(|| std::io::Error::other("invalid content digest"))?;
        let mut source = std::fs::File::open(blob)?;
        let (parent, name) = match path.rsplit_once('/') {
            Some((parent, name)) => (Some(parent), name),
            None => (None, path),
        };
        if let Some(parent) = parent {
            workspace.create_dir_all(parent)?;
        }
        let temporary = format!(".starlings-rewind-{}", uuid::Uuid::new_v4());
        let temporary = match parent {
            Some(parent) => format!("{parent}/{temporary}"),
            None => temporary,
        };
        let _ = name;
        let result = (|| {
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
            let mut file = workspace.open_with(&temporary, &options)?;
            let mut context = ring::digest::Context::new(&ring::digest::SHA256);
            let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
            loop {
                let read = match source.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                };
                context.update(&buffer[..read]);
                file.write_all(&buffer[..read])?;
            }
            if hex_digest(context) != digest {
                return Err(std::io::Error::other(
                    "the kept content does not match its digest",
                ));
            }
            #[cfg(unix)]
            {
                use cap_std::fs::PermissionsExt;
                file.set_permissions(cap_std::fs::Permissions::from_mode(mode))?;
            }
            #[cfg(not(unix))]
            let _ = mode;
            file.sync_all()?;
            drop(file);
            workspace.rename(&temporary, workspace, path)
        })();
        if result.is_err() {
            let _ = workspace.remove_file(&temporary);
        }
        result
    }
}

fn planned_action(current: &FileState, target: &FileState) -> RewindAction {
    match (current, target) {
        (_, FileState::Directory) => RewindAction::DirectoryCreated,
        (FileState::Directory, FileState::Absent) => RewindAction::DirectoryRemoved,
        (_, FileState::Absent) => RewindAction::Removed,
        _ => RewindAction::Restored,
    }
}

// ─── Resource broker glue ────────────────────────────────────────────────────

/// Whether a filesystem provider operation changes the workspace.
pub(crate) fn is_changing_filesystem_operation(operation: &str) -> bool {
    matches!(
        operation,
        "write" | "write_bytes" | "create" | "create_dir" | "edit" | "delete" | "patch"
    )
}

/// The tool-argument paths a changing filesystem operation can touch.
fn affected_paths(operation: &str, target: &str, parameters: &serde_json::Value) -> Vec<String> {
    if operation != "patch" {
        return vec![target.to_string()];
    }
    let mut paths = Vec::new();
    for operation in parameters
        .get("operations")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        for name in ["path", "to"] {
            if let Some(path) = operation
                .get(name)
                .and_then(serde_json::Value::as_str)
                .and_then(|path| crate::vfs::fileops::join_relative(target, path).ok())
            {
                paths.push(path);
            }
        }
    }
    paths
}

fn workspace_root(manager: &dyn SandboxManager, sandbox: SandboxId) -> Option<PathBuf> {
    manager.resolve_file_path(sandbox, Path::new(".")).ok()
}

/// Convert a tool-argument path to a workspace-relative path.
fn workspace_relative(
    manager: &dyn SandboxManager,
    sandbox: SandboxId,
    root: &Path,
    path: &str,
) -> Option<String> {
    let resolved = manager.resolve_file_path(sandbox, Path::new(path)).ok()?;
    let relative = resolved.strip_prefix(root).ok()?;
    let mut components = Vec::new();
    for component in relative.components() {
        match component {
            std::path::Component::Normal(name) => components.push(name.to_str()?),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    (!components.is_empty()).then(|| components.join("/"))
}

impl CheckpointStore {
    /// Capture what a filesystem operation is about to change. `None` when
    /// the operation does not change files or nothing could be captured.
    pub(crate) async fn before_filesystem(
        self: &Arc<Self>,
        manager: Arc<dyn SandboxManager>,
        sandbox: SandboxId,
        operation: &str,
        target: &str,
        parameters: &serde_json::Value,
    ) -> Option<PendingCapture> {
        if !is_changing_filesystem_operation(operation) {
            return None;
        }
        let store = Arc::clone(self);
        let paths = affected_paths(operation, target, parameters);
        let trash = operation == "delete";
        tokio::task::spawn_blocking(move || {
            let root = workspace_root(manager.as_ref(), sandbox)?;
            let paths: Vec<String> = paths
                .iter()
                .filter_map(|path| workspace_relative(manager.as_ref(), sandbox, &root, path))
                .collect();
            if paths.is_empty() {
                return None;
            }
            store.begin_paths(&root, &paths, trash).ok()
        })
        .await
        .ok()
        .flatten()
    }

    /// Capture the workspace manifest before a sandboxed command.
    pub(crate) async fn before_process(
        self: &Arc<Self>,
        manager: Arc<dyn SandboxManager>,
        sandbox: SandboxId,
    ) -> Option<PendingCapture> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let root = workspace_root(manager.as_ref(), sandbox)?;
            store.begin_manifest(&root).ok()
        })
        .await
        .ok()
        .flatten()
    }

    /// Record the checkpoint of a finished operation and report its file
    /// changes to the current [`StepScope`].
    pub(crate) async fn finish_capture(
        self: &Arc<Self>,
        pending: PendingCapture,
        agent: AgentId,
        operation: &str,
        step: StepKind,
    ) {
        let scope = current_scope();
        let meta = StepMeta {
            agent,
            scope: scope.clone(),
            operation: operation.to_string(),
            step,
        };
        let store = Arc::clone(self);
        let record = tokio::task::spawn_blocking(move || store.commit(pending, meta))
            .await
            .ok()
            .flatten();
        if let (Some(scope), Some(record)) = (scope, record) {
            scope.record(record.file_changes());
        }
    }
}

// ─── Kernel API ──────────────────────────────────────────────────────────────

/// Kernel-owned checkpoint and dry-run state.
pub(crate) struct RewindState {
    pub(crate) store: Arc<CheckpointStore>,
    /// Agents whose turns run in dry-run mode.
    pub(crate) dry_run: dashmap::DashSet<AgentId>,
}

impl RewindState {
    /// Open the store under `data_directory`, or an ephemeral one for an
    /// in-memory kernel. A store that cannot be opened falls back to an
    /// ephemeral one so the kernel still starts.
    pub(crate) fn open(data_directory: Option<PathBuf>) -> Result<Self, CheckpointError> {
        let limits = CheckpointLimits::default();
        let store = match data_directory {
            Some(directory) => {
                match CheckpointStore::open(directory.join(CHECKPOINT_DIRECTORY), limits) {
                    Ok(store) => store,
                    Err(error) => {
                        tracing::error!(
                            target: "starlings::checkpoints",
                            %error,
                            "checkpoint store could not be opened; using a temporary store for this run"
                        );
                        CheckpointStore::ephemeral(limits)?
                    }
                }
            }
            None => CheckpointStore::ephemeral(limits)?,
        };
        Ok(Self {
            store,
            dry_run: dashmap::DashSet::new(),
        })
    }
}

/// The checkpoint a rewind without an id goes back to: the first step of
/// the most recent turn, so the whole turn is undone.
///
/// Records left by earlier rewinds are skipped. They belong to no turn, and
/// rewinding to one only reverses that rewind, which is not what "undo the
/// last turn" means after an undo.
pub fn latest_turn_start(checkpoints: &[CheckpointSummary]) -> Option<CheckpointId> {
    let steps = || {
        checkpoints
            .iter()
            .rev()
            .filter(|summary| !matches!(summary.step, StepKind::Rewind { .. }))
    };
    let last = steps().next()?;
    steps()
        .take_while(|summary| summary.turn.is_some() && summary.turn == last.turn)
        .last()
        .map(|summary| summary.id)
        .or(Some(last.id))
}

impl crate::AgentKernelImpl {
    /// The kernel's checkpoint store.
    pub fn checkpoint_store(&self) -> &Arc<CheckpointStore> {
        &self.rewind.store
    }

    /// Replace the checkpoint store limits.
    pub fn set_checkpoint_limits(&self, limits: CheckpointLimits) {
        self.rewind.store.set_limits(limits);
    }

    /// Checkpoints of `agent`, oldest first, optionally restricted to one
    /// conversation. Steps of one turn share a `turn` id.
    pub fn list_checkpoints(
        &self,
        agent: AgentId,
        conversation: Option<&str>,
    ) -> Vec<CheckpointSummary> {
        self.rewind.store.list(agent, conversation)
    }

    fn agent_workspace(&self, agent: AgentId) -> Result<PathBuf, CheckpointError> {
        let sandbox = self
            .sandbox_manager
            .get_sandbox_for_agent(agent)
            .ok_or(CheckpointError::NoWorkspace)?;
        workspace_root(self.sandbox_manager.as_ref(), sandbox).ok_or(CheckpointError::NoWorkspace)
    }

    fn audit_rewind(&self, agent: AgentId, description: String, paths: Vec<String>) {
        use crate::observability::ObservabilityEngine;
        tracing::info!(
            target: "starlings::audit",
            agent_id = %agent,
            "{description}"
        );
        self.observability.log_action(
            agent,
            crate::observability::AgentAction {
                id: uuid::Uuid::new_v4(),
                action_type: "rewind".into(),
                description,
                resources_accessed: paths,
                reasoning: None,
                plan_context: None,
                timestamp: chrono::Utc::now(),
            },
        );
    }

    /// Restore `agent`'s workspace files to their state just before
    /// checkpoint `to`. See [`CheckpointStore::rewind`] for the conflict rule.
    ///
    /// This is an operator action: it is not exposed as a tool and does not
    /// pass through the syscall gate. It is refused while the agent runs a
    /// turn, and is written to the audit log.
    pub async fn rewind_files(
        &self,
        agent: AgentId,
        conversation: Option<&str>,
        to: CheckpointId,
        options: RewindOptions,
    ) -> Result<RewindReport, CheckpointError> {
        let executor = self
            .executors
            .get(&agent)
            .map(|entry| Arc::clone(entry.value()));
        let _idle = match &executor {
            Some(executor) => Some(
                executor
                    .try_lock()
                    .map_err(|_| CheckpointError::AgentBusy)?,
            ),
            None => None,
        };
        self.rewind_files_idle(agent, conversation, to, options)
            .await
    }

    async fn rewind_files_idle(
        &self,
        agent: AgentId,
        conversation: Option<&str>,
        to: CheckpointId,
        options: RewindOptions,
    ) -> Result<RewindReport, CheckpointError> {
        let workspace = self.agent_workspace(agent)?;
        let store = Arc::clone(&self.rewind.store);
        let conversation_owned = conversation.map(str::to_string);
        let report = tokio::task::spawn_blocking(move || {
            store.rewind(
                &workspace,
                agent,
                conversation_owned.as_deref(),
                to,
                options,
            )
        })
        .await
        .map_err(|error| io_error("rewind task", error))??;
        if report.applied {
            self.audit_rewind(
                agent,
                format!(
                    "rewound files to checkpoint {to} (force={}, undone steps={}, conflicts={}, not restorable={}, rewind checkpoint={})",
                    options.force,
                    report.undone.len(),
                    report.conflicts().len(),
                    report.not_restorable().len(),
                    report
                        .rewind_checkpoint
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "none".into()),
                ),
                report.files.iter().map(|file| file.path.clone()).collect(),
            );
        }
        Ok(report)
    }

    /// Fork `conversation` to the messages before the turn that checkpoint
    /// `to` belongs to. The original conversation is left unchanged; the fork
    /// gets a new id. When the kernel holds an executor for the agent it is
    /// switched to the fork.
    pub async fn rewind_conversation(
        &self,
        agent: AgentId,
        conversation: &str,
        to: CheckpointId,
    ) -> Result<ConversationRewind, CheckpointError> {
        let executor = self
            .executors
            .get(&agent)
            .map(|entry| Arc::clone(entry.value()));
        let mut idle = match &executor {
            Some(executor) => Some(
                executor
                    .try_lock()
                    .map_err(|_| CheckpointError::AgentBusy)?,
            ),
            None => None,
        };
        self.rewind_conversation_idle(agent, conversation, to, idle.as_deref_mut())
    }

    fn rewind_conversation_idle(
        &self,
        agent: AgentId,
        conversation: &str,
        to: CheckpointId,
        executor: Option<&mut crate::execution::AgentExecutor>,
    ) -> Result<ConversationRewind, CheckpointError> {
        let record = self
            .rewind
            .store
            .get(agent, to)
            .filter(|record| record.conversation.as_deref() == Some(conversation))
            .ok_or(CheckpointError::NotFound)?;
        let conversation_error =
            |error: crate::ContextError| CheckpointError::Conversation(error.to_string());
        let owner = self
            .context_manager
            .list_conversations()
            .into_iter()
            .find(|(id, _, _)| id == conversation)
            .map(|(_, owner, _)| owner);
        if owner.as_deref() != Some(agent.to_string().as_str()) {
            return Err(CheckpointError::NotFound);
        }
        let messages = self
            .context_manager
            .load_conversation(conversation)
            .map_err(conversation_error)?;
        let is_turn_start = |index: usize| {
            let Some(digest) = record.user_message_digest.as_deref() else {
                return true;
            };
            messages[index.min(messages.len())..]
                .iter()
                .find(|message| message.role == "user")
                .is_some_and(|message| {
                    crate::resources::opaque_identity(message.content.as_bytes()) == digest
                })
        };
        let keep = match record.conversation_messages {
            Some(index) if index <= messages.len() && is_turn_start(index) => index,
            // The stored history was compacted since: find the turn's user
            // message again.
            _ => record
                .user_message_digest
                .as_deref()
                .and_then(|digest| {
                    messages.iter().rposition(|message| {
                        message.role == "user"
                            && crate::resources::opaque_identity(message.content.as_bytes())
                                == digest
                    })
                })
                .ok_or_else(|| {
                    CheckpointError::Conversation(
                        "the start of the turn can no longer be located in the conversation".into(),
                    )
                })?,
        };
        let forked = uuid::Uuid::new_v4().to_string();
        let kept = messages[..keep].to_vec();
        self.context_manager
            .save_conversation(&forked, agent, &kept)
            .map_err(conversation_error)?;
        if let Some(executor) = executor {
            executor.restore_history(forked.clone(), kept);
        }
        self.audit_rewind(
            agent,
            format!(
                "rewound conversation {conversation} to before checkpoint {to}: forked as {forked} with {keep} messages"
            ),
            Vec::new(),
        );
        Ok(ConversationRewind {
            original: conversation.to_string(),
            forked,
            messages_kept: keep,
        })
    }

    /// Rewind files, the conversation, or both to just before checkpoint
    /// `to`. Files are restored first; the conversation is forked only when
    /// the file rewind did not fail outright.
    pub async fn rewind(
        &self,
        agent: AgentId,
        conversation: &str,
        to: CheckpointId,
        scope: RewindScope,
        options: RewindOptions,
    ) -> Result<RewindReport, CheckpointError> {
        let executor = self
            .executors
            .get(&agent)
            .map(|entry| Arc::clone(entry.value()));
        let mut idle = match &executor {
            Some(executor) => Some(
                executor
                    .try_lock()
                    .map_err(|_| CheckpointError::AgentBusy)?,
            ),
            None => None,
        };
        let mut report = if scope == RewindScope::ConversationOnly {
            if self
                .rewind
                .store
                .get(agent, to)
                .is_none_or(|record| record.conversation.as_deref() != Some(conversation))
            {
                return Err(CheckpointError::NotFound);
            }
            RewindReport {
                to,
                applied: !options.preview,
                rewind_checkpoint: None,
                undone: Vec::new(),
                incomplete_steps: Vec::new(),
                files: Vec::new(),
                conversation: None,
            }
        } else {
            self.rewind_files_idle(agent, Some(conversation), to, options)
                .await?
        };
        if scope != RewindScope::FilesOnly && !options.preview {
            report.conversation = Some(self.rewind_conversation_idle(
                agent,
                conversation,
                to,
                idle.as_deref_mut(),
            )?);
        }
        Ok(report)
    }

    /// Undo the agent's most recent checkpointed step (in `conversation`,
    /// when one is given). Undoing a rewind redoes what it undid.
    pub async fn undo_last_step(
        &self,
        agent: AgentId,
        conversation: Option<&str>,
        options: RewindOptions,
    ) -> Result<RewindReport, CheckpointError> {
        let last = self
            .rewind
            .store
            .list(agent, conversation)
            .last()
            .map(|summary| summary.id)
            .ok_or(CheckpointError::NotFound)?;
        self.rewind_files(agent, conversation, last, options).await
    }

    /// Decide what the syscall gate would do with a tool call, without
    /// executing it, consuming an approval, reserving a tool slot, or
    /// counting a denial. See [`crate::tools::ToolRegistry::dry_run_call`].
    pub async fn dry_run_tool_call(
        &self,
        agent: AgentId,
        name: &str,
        arguments: &serde_json::Value,
    ) -> crate::tools::DryRunVerdict {
        self.tool_registry
            .dry_run_call(&self.syscall_gate, agent, name, arguments)
            .await
    }

    /// Switch dry-run mode for `agent`'s turns run through the kernel: the
    /// model runs normally and read-only tools execute, but no changing tool
    /// call is executed. See [`crate::execution::AgentExecutor::set_dry_run`].
    pub fn set_dry_run(&self, agent: AgentId, dry_run: bool) {
        if dry_run {
            self.rewind.dry_run.insert(agent);
        } else {
            self.rewind.dry_run.remove(&agent);
        }
    }

    /// Whether `agent`'s turns run in dry-run mode.
    pub fn dry_run(&self, agent: AgentId) -> bool {
        self.rewind.dry_run.contains(&agent)
    }
}

#[cfg(test)]
#[path = "file_checkpoints_tests.rs"]
mod tests;
