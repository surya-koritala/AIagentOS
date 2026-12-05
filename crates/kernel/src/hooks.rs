//! Operator hooks on the tool-call path.
//!
//! Linux analogue: Linux Security Module (LSM) hooks and audit hooks in the
//! syscall path, with the decision made in user space the way a `seccomp`
//! user-notification supervisor makes it. A hook is an operator-configured
//! program that the kernel runs at a fixed point of an agent's turn:
//!
//! | Event | When | What the reply can do |
//! |---|---|---|
//! | `pre_tool_use` | after the gate's declaration, namespace, run-mode, skill-scope, capability and MAC stages admitted the call, before approval is asked for | deny the call with a reason, or raise no objection |
//! | `post_tool_use` | after an admitted call ran | add a bounded note to the result, marked as hook output |
//! | `turn_end` | when a turn finishes (not when it pauses) | nothing; observe only |
//! | `session_start` | before the first turn of a conversation | nothing; observe only |
//!
//! A hook can only take away. "allow" means "no objection": the gate still
//! runs every stage of its decision function afterwards, approval included,
//! so no hook reply can approve a call, skip a stage, or widen a capability.
//!
//! Hooks run inside the native process sandbox (bubblewrap + seccomp, the
//! same launcher `run_command` uses) with the agent's workspace bound
//! read-only and no network. The event arrives as one JSON object on
//! standard input; the reply is one JSON object on standard output. A
//! `pre_tool_use` hook that times out, exits non-zero, cannot be started,
//! or replies with anything but `{"decision":"allow"}` or
//! `{"decision":"deny","reason":"..."}` denies the call (fail closed). Any
//! other hook's failure is ignored for the turn and recorded. Every run is
//! written to the audit log and listed in the run receipt.
//!
//! Workspace hooks (`.starlings/hooks.toml` in the agent's workspace) are
//! repository content, which is untrusted, so they are read only when the
//! operator sets `allow_workspace_hooks = true`. They cannot ask for extra
//! read-only host paths.

use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::AgentId;

/// Default time a hook may run, in milliseconds.
pub const DEFAULT_HOOK_TIMEOUT_MS: u64 = 5_000;
/// Longest `timeout_ms` a hook may ask for: the sandbox's own wall clock.
pub const MAX_HOOK_TIMEOUT_MS: u64 = 30_000;
/// Cap on each of a hook's standard output and error streams.
pub const HOOK_MAX_OUTPUT_BYTES: u64 = 64 * 1024;
/// Largest file a hook may write (inside its private `/tmp`).
pub const HOOK_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Longest deny reason kept from a hook, in bytes.
pub const MAX_HOOK_REASON_BYTES: usize = 512;
/// Longest note a `post_tool_use` hook may add to a tool result, in bytes.
pub const MAX_HOOK_NOTE_BYTES: usize = 1024;
/// Longest tool result passed to a `post_tool_use` hook, in bytes.
pub const MAX_HOOK_RESULT_BYTES: usize = 16 * 1024;
/// Most hooks one source (the configuration or a workspace) may declare.
pub const MAX_HOOKS: usize = 32;
/// Workspace hooks file, relative to the workspace root.
pub const WORKSPACE_HOOKS_FILE: &str = ".starlings/hooks.toml";
/// Largest workspace hooks file read, in bytes.
pub const MAX_WORKSPACE_HOOKS_FILE_BYTES: u64 = 64 * 1024;
/// Text that introduces a `post_tool_use` note in a tool result.
pub const HOOK_NOTE_MARKER: &str = "[hook note";

/// Where in a turn a hook runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    /// Before an admitted tool call is executed (and before approval).
    PreToolUse,
    /// After an admitted tool call ran.
    PostToolUse,
    /// When a turn finishes.
    TurnEnd,
    /// Before the first turn of a conversation.
    SessionStart,
}

impl HookEvent {
    /// The event name used in configuration, on the wire and in receipts.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreToolUse => "pre_tool_use",
            Self::PostToolUse => "post_tool_use",
            Self::TurnEnd => "turn_end",
            Self::SessionStart => "session_start",
        }
    }

    fn is_tool_event(self) -> bool {
        matches!(self, Self::PreToolUse | Self::PostToolUse)
    }
}

/// Who configured a hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookSource {
    /// The operator's configuration file (`[[hooks]]`).
    Operator,
    /// The agent's workspace (`.starlings/hooks.toml`), honoured only when
    /// the operator allows workspace hooks.
    Workspace,
}

impl HookSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Workspace => "workspace",
        }
    }
}

/// One hook as written in `[[hooks]]` (configuration) or in a workspace
/// hooks file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSpec {
    /// Name shown in receipts, audit records and denial messages. Defaults
    /// to `<source>-<index>`. Letters, digits, `-`, `_` and `.` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// When the hook runs.
    pub event: HookEvent,
    /// Tool-name matcher for `pre_tool_use` and `post_tool_use`: an exact
    /// name, or a pattern where `*` matches any run of characters (for
    /// example `mcp__github__*`). It is matched against the tool name only,
    /// never the arguments. Absent: every tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Program and arguments, executed by argv (no shell). An operator hook's
    /// program is an absolute path (bound read-only into the sandbox) or a
    /// bare name found on the sandbox `PATH`. A workspace hook's program may
    /// also be a path relative to the workspace.
    pub command: Vec<String>,
    /// Wall-clock limit in milliseconds (1 to [`MAX_HOOK_TIMEOUT_MS`]).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Extra host paths the hook may read (bound read-only at the same
    /// path), for example the directory of a script. Operator hooks only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only_paths: Vec<PathBuf>,
}

fn default_timeout_ms() -> u64 {
    DEFAULT_HOOK_TIMEOUT_MS
}

/// How one hook run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutcome {
    /// A `pre_tool_use` hook raised no objection.
    Allow,
    /// A `pre_tool_use` hook denied the call.
    Deny,
    /// The hook ran and replied; nothing to act on.
    Ok,
    /// A `post_tool_use` hook added a note to the result.
    Note,
    /// The hook could not be run, timed out, exited non-zero, or replied
    /// with malformed output. For `pre_tool_use` the call was denied.
    Error,
}

impl HookOutcome {
    /// Name used in receipts.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ok => "ok",
            Self::Note => "note",
            Self::Error => "error",
        }
    }
}

/// The record of one hook run, kept in the tool-call receipt (tool events)
/// or the run receipt (turn events).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRun {
    /// Hook name.
    pub hook: String,
    /// Event the hook ran for.
    pub event: HookEvent,
    /// Who configured it.
    pub source: HookSource,
    /// How it ended.
    pub outcome: HookOutcome,
    /// Deny reason or failure, bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Wall-clock time of the run.
    pub duration_ms: u64,
}

/// One hook program launch, as handed to a [`HookRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookInvocation {
    /// The agent whose turn the hook runs in; its workspace is bound
    /// read-only.
    pub agent_id: AgentId,
    /// Program, resolved inside the sandbox.
    pub program: String,
    /// Arguments, passed verbatim.
    pub arguments: Vec<String>,
    /// The JSON event, written to standard input.
    pub stdin: Vec<u8>,
    /// Wall-clock limit.
    pub timeout: Duration,
    /// Host paths bound read-only at the same path (validated).
    pub readonly_paths: Vec<PathBuf>,
}

/// What a hook program produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookProcessOutput {
    /// Standard output, UTF-8.
    pub stdout: String,
    /// Exit status; `None` when the program was killed by a signal.
    pub exit_code: Option<i32>,
}

/// Runs hook programs. The kernel's runner is [`SandboxHookRunner`];
/// in-process embedders and tests may supply another confinement.
#[async_trait::async_trait]
pub trait HookRunner: Send + Sync {
    /// Run one hook program to completion.
    async fn run(&self, invocation: &HookInvocation) -> Result<HookProcessOutput, String>;
    /// Host path of the agent's workspace, for workspace hooks.
    fn workspace_dir(&self, agent_id: AgentId) -> Option<PathBuf>;
}

/// The kernel's hook runner: the native process sandbox of the agent's
/// sandbox manager ([`crate::sandbox::SandboxManagerImpl::run_hook_process`]).
pub struct SandboxHookRunner {
    sandbox: Arc<crate::sandbox::SandboxManagerImpl>,
}

impl SandboxHookRunner {
    /// Run hooks through `sandbox`.
    pub fn new(sandbox: Arc<crate::sandbox::SandboxManagerImpl>) -> Self {
        Self { sandbox }
    }
}

#[async_trait::async_trait]
impl HookRunner for SandboxHookRunner {
    async fn run(&self, invocation: &HookInvocation) -> Result<HookProcessOutput, String> {
        self.sandbox.run_hook_process(invocation).await
    }

    fn workspace_dir(&self, agent_id: AgentId) -> Option<PathBuf> {
        self.sandbox.workspace_dir_for_agent(agent_id)
    }
}

/// A validated hook, ready to run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedHook {
    name: String,
    event: HookEvent,
    matcher: Option<String>,
    program: String,
    arguments: Vec<String>,
    timeout: Duration,
    readonly_paths: Vec<PathBuf>,
    source: HookSource,
}

impl ResolvedHook {
    fn matches(&self, event: HookEvent, tool: Option<&str>) -> bool {
        if self.event != event {
            return false;
        }
        match (&self.matcher, tool) {
            (None, _) => true,
            (Some(pattern), Some(tool)) => tool_matches(pattern, tool),
            (Some(_), None) => false,
        }
    }
}

/// Whether `pattern` (an exact tool name, or one with `*` wildcards that
/// match any run of characters) matches `tool`. Only the name is matched.
pub fn tool_matches(pattern: &str, tool: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let tool: Vec<char> = tool.chars().collect();
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < tool.len() {
        if p < pattern.len() && pattern[p] != '*' && pattern[p] == tool[t] {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if let Some((star_p, star_t)) = star {
            p = star_p + 1;
            t = star_t + 1;
            star = Some((star_p, star_t + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|character| *character == '*')
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_matcher(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= 256
        && pattern
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '*'))
}

impl HookSpec {
    fn resolve(&self, source: HookSource, index: usize) -> Result<ResolvedHook, String> {
        let name = match &self.name {
            Some(name) if valid_name(name) => name.clone(),
            Some(name) => {
                return Err(format!(
                    "hook name {name:?} must be 1-64 letters, digits, '-', '_' or '.'"
                ))
            }
            None => format!("{}-{index}", source.as_str()),
        };
        let context = |problem: String| format!("hook '{name}': {problem}");
        if !(1..=MAX_HOOK_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(context(format!(
                "timeout_ms must be between 1 and {MAX_HOOK_TIMEOUT_MS}"
            )));
        }
        if let Some(pattern) = &self.tool {
            if !self.event.is_tool_event() {
                return Err(context(format!(
                    "a tool matcher only applies to pre_tool_use and post_tool_use, not {}",
                    self.event.as_str()
                )));
            }
            if !valid_matcher(pattern) {
                return Err(context(format!(
                    "tool matcher {pattern:?} must be a tool name, optionally with '*' wildcards"
                )));
            }
        }
        let Some((program, arguments)) = self.command.split_first() else {
            return Err(context("command must name a program".into()));
        };
        if self.command.len() > 64
            || self
                .command
                .iter()
                .any(|part| part.len() > 4096 || part.contains('\0'))
        {
            return Err(context(
                "command may have at most 64 parts of at most 4096 bytes, without NUL".into(),
            ));
        }
        if program.is_empty() {
            return Err(context("command must name a program".into()));
        }
        let mut readonly_paths = Vec::new();
        let program_path = Path::new(program);
        let program = match source {
            HookSource::Operator => {
                if program_path.is_absolute() {
                    let canonical = std::fs::canonicalize(program_path).map_err(|error| {
                        context(format!("program {program} cannot be resolved: {error}"))
                    })?;
                    if !canonical.is_file() {
                        return Err(context(format!("program {program} is not a file")));
                    }
                    readonly_paths.push(canonical.clone());
                    canonical.to_string_lossy().into_owned()
                } else if program.contains('/') || program.contains('\\') {
                    return Err(context(format!(
                        "program {program} must be an absolute path or a bare name on the sandbox PATH"
                    )));
                } else {
                    program.clone()
                }
            }
            HookSource::Workspace => {
                if !self.read_only_paths.is_empty() {
                    return Err(context(
                        "a workspace hook cannot ask for read_only_paths".into(),
                    ));
                }
                if program_path
                    .components()
                    .any(|component| matches!(component, Component::ParentDir))
                {
                    return Err(context(format!("program {program} may not contain '..'")));
                }
                program.clone()
            }
        };
        for path in &self.read_only_paths {
            if !path.is_absolute() {
                return Err(context(format!(
                    "read_only_paths entry {} must be absolute",
                    path.display()
                )));
            }
            let canonical = std::fs::canonicalize(path).map_err(|error| {
                context(format!(
                    "read_only_paths entry {} cannot be resolved: {error}",
                    path.display()
                ))
            })?;
            if canonical.parent().is_none() {
                return Err(context("read_only_paths may not contain '/'".into()));
            }
            readonly_paths.push(canonical);
        }
        Ok(ResolvedHook {
            name,
            event: self.event,
            matcher: self.tool.clone(),
            program,
            arguments: arguments.to_vec(),
            timeout: Duration::from_millis(self.timeout_ms),
            readonly_paths,
            source,
        })
    }
}

fn resolve_all(specs: &[HookSpec], source: HookSource) -> Result<Vec<ResolvedHook>, String> {
    if specs.len() > MAX_HOOKS {
        return Err(format!("at most {MAX_HOOKS} hooks may be configured"));
    }
    let hooks = specs
        .iter()
        .enumerate()
        .map(|(index, spec)| spec.resolve(source, index))
        .collect::<Result<Vec<_>, _>>()?;
    for (index, hook) in hooks.iter().enumerate() {
        if hooks[..index].iter().any(|other| other.name == hook.name) {
            return Err(format!("hook name '{}' is used more than once", hook.name));
        }
    }
    Ok(hooks)
}

/// Validate operator hook declarations without building a manager (for
/// configuration checks).
pub fn validate_hooks(specs: &[HookSpec]) -> Result<(), String> {
    resolve_all(specs, HookSource::Operator).map(|_| ())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceHooksFile {
    #[serde(default)]
    hooks: Vec<HookSpec>,
}

/// Read and validate a workspace's hooks file. `Ok(empty)` when there is
/// none. A symbolic link at `.starlings` or at the file is refused rather
/// than followed, and parse errors never quote the file.
fn load_workspace_hooks(workspace: &Path) -> Result<Vec<ResolvedHook>, String> {
    let directory = workspace.join(".starlings");
    match std::fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("workspace hooks unreadable: {error}")),
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => return Err("workspace .starlings is not a directory".into()),
    }
    let file = workspace.join(WORKSPACE_HOOKS_FILE);
    let metadata = match std::fs::symlink_metadata(&file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("workspace hooks unreadable: {error}")),
        Ok(metadata) => metadata,
    };
    if !metadata.file_type().is_file() {
        return Err(format!("{WORKSPACE_HOOKS_FILE} is not a regular file"));
    }
    if metadata.len() > MAX_WORKSPACE_HOOKS_FILE_BYTES {
        return Err(format!(
            "{WORKSPACE_HOOKS_FILE} is larger than {MAX_WORKSPACE_HOOKS_FILE_BYTES} bytes"
        ));
    }
    let text = std::fs::read_to_string(&file)
        .map_err(|_| format!("{WORKSPACE_HOOKS_FILE} is not readable UTF-8"))?;
    let parsed: WorkspaceHooksFile = toml::from_str(&text)
        .map_err(|error| format!("{WORKSPACE_HOOKS_FILE} is invalid: {}", error.message()))?;
    resolve_all(&parsed.hooks, HookSource::Workspace)
}

/// Where a hook runs: the agent and, when known, the conversation (thread)
/// and tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookContext {
    /// The agent whose turn it is.
    pub agent_id: AgentId,
    /// The agent's gate PID, for audit records (0 when unknown).
    pub pid: u64,
    /// Conversation id.
    pub thread_id: Option<String>,
    /// Provider-assigned tool-call id.
    pub call_id: Option<String>,
}

impl HookContext {
    /// A context for `agent_id`, filling the thread and call from the
    /// current [`HookScope`] when one is entered.
    pub fn new(agent_id: AgentId, pid: u64) -> Self {
        let scope = HookScope::current();
        Self {
            agent_id,
            pid,
            thread_id: scope.as_ref().and_then(|scope| scope.thread_id.clone()),
            call_id: scope.and_then(|scope| scope.call_id.clone()),
        }
    }
}

/// A `pre_tool_use` hook's refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDenial {
    /// The hook that denied (or failed, which denies).
    pub hook: String,
    /// Why, bounded.
    pub reason: String,
}

/// A note a `post_tool_use` hook added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookNote {
    /// The hook that wrote it.
    pub hook: String,
    /// The note, bounded.
    pub note: String,
}

impl HookNote {
    /// The note as appended to a tool result: marked as hook output so
    /// neither the model nor a reader mistakes it for the tool's own.
    pub fn render(&self) -> String {
        format!(
            "\n\n{HOOK_NOTE_MARKER} from '{}'; added by an operator hook, not part of the tool output]\n{}",
            self.hook, self.note
        )
    }
}

/// Collects the hook runs of one tool call (or turn) so the executor can put
/// them in the receipt. Entered around the call with [`HookScope::enter`].
#[derive(Debug, Clone, Default)]
pub struct HookScope {
    thread_id: Option<String>,
    call_id: Option<String>,
    runs: Arc<Mutex<Vec<HookRun>>>,
}

tokio::task_local! {
    static HOOK_SCOPE: HookScope;
}

impl HookScope {
    /// A scope for one tool call in a conversation.
    pub fn new(thread_id: Option<String>, call_id: Option<String>) -> Self {
        Self {
            thread_id,
            call_id,
            runs: Arc::default(),
        }
    }

    /// Run `future` with this scope current.
    pub async fn enter<F: Future>(&self, future: F) -> F::Output {
        HOOK_SCOPE.scope(self.clone(), future).await
    }

    /// The runs recorded so far, removed from the scope.
    pub fn take_runs(&self) -> Vec<HookRun> {
        std::mem::take(&mut *self.runs.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn current() -> Option<Self> {
        HOOK_SCOPE.try_with(Clone::clone).ok()
    }

    fn record(&self, run: HookRun) {
        self.runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(run);
    }
}

/// Bound `text` to `max` bytes at a character boundary, replacing control
/// characters other than newline and tab.
fn bounded(text: &str, max: usize) -> String {
    let mut out = String::new();
    for character in text.trim().chars() {
        let character = if character.is_control() && character != '\n' && character != '\t' {
            ' '
        } else {
            character
        };
        if out.len() + character.len_utf8() > max {
            out.push('…');
            break;
        }
        out.push(character);
    }
    out
}

/// The hook subsystem: validated operator hooks, the workspace-hook switch,
/// the runner and the audit sink.
pub struct HookManager {
    operator: Vec<ResolvedHook>,
    allow_workspace: bool,
    runner: Arc<dyn HookRunner>,
    audit: Option<Arc<dyn crate::syscall_gate::AuditSink>>,
}

impl std::fmt::Debug for HookManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HookManager")
            .field("operator", &self.operator.len())
            .field("allow_workspace", &self.allow_workspace)
            .finish()
    }
}

impl HookManager {
    /// Validate `specs` (operator hooks) and build a manager that runs hooks
    /// with `runner`. `allow_workspace` honours `.starlings/hooks.toml`.
    pub fn new(
        specs: &[HookSpec],
        allow_workspace: bool,
        runner: Arc<dyn HookRunner>,
    ) -> Result<Self, String> {
        Ok(Self {
            operator: resolve_all(specs, HookSource::Operator)?,
            allow_workspace,
            runner,
            audit: None,
        })
    }

    /// Write every hook run to `sink` (the kernel's audit log).
    pub fn with_audit_sink(mut self, sink: Arc<dyn crate::syscall_gate::AuditSink>) -> Self {
        self.audit = Some(sink);
        self
    }

    /// Whether no hook can ever run: no operator hooks and workspace hooks
    /// disabled.
    pub fn is_inert(&self) -> bool {
        self.operator.is_empty() && !self.allow_workspace
    }

    /// The hooks for `event` (and `tool`), operator hooks first. An invalid
    /// workspace hooks file is an error, which fails `pre_tool_use` closed.
    fn hooks_for(
        &self,
        agent_id: AgentId,
        event: HookEvent,
        tool: Option<&str>,
    ) -> Result<Vec<ResolvedHook>, String> {
        let mut hooks: Vec<ResolvedHook> = self
            .operator
            .iter()
            .filter(|hook| hook.matches(event, tool))
            .cloned()
            .collect();
        if self.allow_workspace {
            if let Some(workspace) = self.runner.workspace_dir(agent_id) {
                hooks.extend(
                    load_workspace_hooks(&workspace)?
                        .into_iter()
                        .filter(|hook| hook.matches(event, tool)),
                );
            }
        }
        Ok(hooks)
    }

    fn record(&self, context: &HookContext, run: &HookRun, tool: Option<&str>, denied: bool) {
        tracing::info!(
            target: "starlings::hooks",
            agent = %context.agent_id,
            hook = %run.hook,
            event = run.event.as_str(),
            outcome = run.outcome.as_str(),
            duration_ms = run.duration_ms,
            "hook ran"
        );
        if let Some(sink) = &self.audit {
            sink.audit(crate::syscall_gate::AuditEvent {
                agent: context.agent_id,
                pid: context.pid,
                tool: format!("hook:{}", run.hook),
                action: HOOK_AUDIT_ACTION,
                resource: crate::resources::opaque_identity(
                    format!("{}:{}", run.event.as_str(), tool.unwrap_or_default()).as_bytes(),
                ),
                decision: if denied {
                    crate::syscall_gate::AuditDecision::Denied
                } else {
                    crate::syscall_gate::AuditDecision::Allowed
                },
            });
        }
        if let Some(scope) = HookScope::current() {
            scope.record(run.clone());
        }
    }

    /// Run one hook and return the reply object or the failure.
    async fn invoke(
        &self,
        hook: &ResolvedHook,
        context: &HookContext,
        mut event: serde_json::Value,
    ) -> (
        u64,
        Result<serde_json::Map<String, serde_json::Value>, String>,
    ) {
        if let Some(object) = event.as_object_mut() {
            object.insert("hook".into(), hook.name.clone().into());
            object.insert("event".into(), hook.event.as_str().into());
            object.insert("agent_id".into(), context.agent_id.to_string().into());
            object.insert(
                "thread_id".into(),
                context
                    .thread_id
                    .clone()
                    .map_or(serde_json::Value::Null, Into::into),
            );
        }
        let invocation = HookInvocation {
            agent_id: context.agent_id,
            program: hook.program.clone(),
            arguments: hook.arguments.clone(),
            stdin: serde_json::to_vec(&event).unwrap_or_default(),
            timeout: hook.timeout,
            readonly_paths: hook.readonly_paths.clone(),
        };
        let started = Instant::now();
        // The sandbox enforces the timeout itself; this bound also covers a
        // runner that does not.
        let outcome = tokio::time::timeout(
            hook.timeout + Duration::from_millis(250),
            self.runner.run(&invocation),
        )
        .await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let reply = match outcome {
            Err(_) => Err(format!("timed out after {} ms", hook.timeout.as_millis())),
            Ok(Err(error)) => Err(bounded(&error, MAX_HOOK_REASON_BYTES)),
            Ok(Ok(output)) if output.exit_code != Some(0) => Err(match output.exit_code {
                Some(code) => format!("exited with status {code}"),
                None => "was killed by a signal".to_string(),
            }),
            Ok(Ok(output)) => match serde_json::from_str::<serde_json::Value>(output.stdout.trim())
            {
                Ok(serde_json::Value::Object(object)) => Ok(object),
                _ => Err("replied with output that is not one JSON object".to_string()),
            },
        };
        (duration_ms, reply)
    }

    /// Run the `pre_tool_use` hooks that match `tool`, in order, stopping at
    /// the first denial. `Ok(())` means no hook objected; it grants nothing.
    /// Any failure denies (fail closed).
    pub async fn pre_tool_use(
        &self,
        context: &HookContext,
        tool: &str,
        arguments: &serde_json::Value,
    ) -> Result<(), HookDenial> {
        let hooks = self
            .hooks_for(context.agent_id, HookEvent::PreToolUse, Some(tool))
            .map_err(|error| HookDenial {
                hook: "workspace".into(),
                reason: format!(
                    "workspace hooks could not be loaded ({}); pre_tool_use hooks fail closed",
                    bounded(&error, MAX_HOOK_REASON_BYTES)
                ),
            })?;
        for hook in hooks {
            let event = serde_json::json!({
                "tool": tool,
                "arguments": arguments,
                "call_id": context.call_id,
            });
            let (duration_ms, reply) = self.invoke(&hook, context, event).await;
            let verdict = match reply {
                Err(failure) => Err((
                    HookOutcome::Error,
                    format!("hook failed ({failure}); pre_tool_use hooks fail closed"),
                )),
                Ok(object) => match object.get("decision").and_then(|value| value.as_str()) {
                    Some("allow") => Ok(()),
                    Some("deny") => Err((
                        HookOutcome::Deny,
                        object
                            .get("reason")
                            .and_then(|value| value.as_str())
                            .map(|reason| bounded(reason, MAX_HOOK_REASON_BYTES))
                            .filter(|reason| !reason.is_empty())
                            .unwrap_or_else(|| "denied by hook".to_string()),
                    )),
                    _ => Err((
                        HookOutcome::Error,
                        "hook reply has no valid decision (\"allow\" or \"deny\"); pre_tool_use hooks fail closed".to_string(),
                    )),
                },
            };
            let run = HookRun {
                hook: hook.name.clone(),
                event: HookEvent::PreToolUse,
                source: hook.source,
                outcome: if verdict.is_ok() {
                    HookOutcome::Allow
                } else {
                    verdict.as_ref().err().map_or(HookOutcome::Error, |e| e.0)
                },
                detail: verdict.as_ref().err().map(|(_, reason)| reason.clone()),
                duration_ms,
            };
            self.record(context, &run, Some(tool), verdict.is_err());
            if let Err((_, reason)) = verdict {
                return Err(HookDenial {
                    hook: hook.name,
                    reason,
                });
            }
        }
        Ok(())
    }

    /// Run the `post_tool_use` hooks that match `tool` and return their
    /// notes. Failures are recorded and otherwise ignored.
    pub async fn post_tool_use(
        &self,
        context: &HookContext,
        tool: &str,
        arguments: &serde_json::Value,
        result: &str,
        failure: Option<&str>,
    ) -> Vec<HookNote> {
        let hooks = match self.hooks_for(context.agent_id, HookEvent::PostToolUse, Some(tool)) {
            Ok(hooks) => hooks,
            Err(error) => {
                self.record_load_failure(context, HookEvent::PostToolUse, &error);
                return Vec::new();
            }
        };
        let mut notes = Vec::new();
        for hook in hooks {
            let event = serde_json::json!({
                "tool": tool,
                "arguments": arguments,
                "call_id": context.call_id,
                "result": bounded(result, MAX_HOOK_RESULT_BYTES),
                "failure": failure,
            });
            let (duration_ms, reply) = self.invoke(&hook, context, event).await;
            let (outcome, detail) = match reply {
                Err(failure) => (HookOutcome::Error, Some(failure)),
                Ok(object) => match object.get("note") {
                    None | Some(serde_json::Value::Null) => (HookOutcome::Ok, None),
                    Some(serde_json::Value::String(note)) if !note.trim().is_empty() => {
                        notes.push(HookNote {
                            hook: hook.name.clone(),
                            note: bounded(note, MAX_HOOK_NOTE_BYTES),
                        });
                        (HookOutcome::Note, None)
                    }
                    Some(serde_json::Value::String(_)) => (HookOutcome::Ok, None),
                    Some(_) => (
                        HookOutcome::Error,
                        Some("hook reply 'note' is not a string; ignored".to_string()),
                    ),
                },
            };
            let run = HookRun {
                hook: hook.name.clone(),
                event: HookEvent::PostToolUse,
                source: hook.source,
                outcome,
                detail,
                duration_ms,
            };
            self.record(context, &run, Some(tool), false);
        }
        notes
    }

    /// Run the hooks of a turn-level event (`turn_end`, `session_start`)
    /// and return their runs. Failures are recorded and otherwise ignored.
    pub async fn observe(
        &self,
        context: &HookContext,
        event_kind: HookEvent,
        details: serde_json::Value,
    ) -> Vec<HookRun> {
        let hooks = match self.hooks_for(context.agent_id, event_kind, None) {
            Ok(hooks) => hooks,
            Err(error) => {
                return self
                    .record_load_failure(context, event_kind, &error)
                    .into_iter()
                    .collect()
            }
        };
        let mut runs = Vec::new();
        for hook in hooks {
            let (duration_ms, reply) = self.invoke(&hook, context, details.clone()).await;
            let run = HookRun {
                hook: hook.name.clone(),
                event: event_kind,
                source: hook.source,
                outcome: if reply.is_ok() {
                    HookOutcome::Ok
                } else {
                    HookOutcome::Error
                },
                detail: reply.err(),
                duration_ms,
            };
            self.record(context, &run, None, false);
            runs.push(run);
        }
        runs
    }

    fn record_load_failure(
        &self,
        context: &HookContext,
        event: HookEvent,
        error: &str,
    ) -> Option<HookRun> {
        let run = HookRun {
            hook: "workspace".into(),
            event,
            source: HookSource::Workspace,
            outcome: HookOutcome::Error,
            detail: Some(bounded(error, MAX_HOOK_REASON_BYTES)),
            duration_ms: 0,
        };
        self.record(context, &run, None, false);
        Some(run)
    }
}

/// Action label of hook runs in the audit log.
pub const HOOK_AUDIT_ACTION: &str = "hook";

#[cfg(test)]
mod tests {
    use super::*;

    /// A runner that answers in-process, so the hook protocol can be tested
    /// on every platform. The sandboxed runner is tested in
    /// `crates/kernel/tests/hooks_sandbox.rs` where bubblewrap is available.
    type ReplyFn = dyn Fn(&HookInvocation) -> Result<HookProcessOutput, String> + Send + Sync;

    struct ScriptedRunner {
        reply: Box<ReplyFn>,
        delay: Duration,
        calls: Mutex<Vec<HookInvocation>>,
        workspace: Option<PathBuf>,
    }

    impl ScriptedRunner {
        fn new(
            reply: impl Fn(&HookInvocation) -> Result<HookProcessOutput, String> + Send + Sync + 'static,
        ) -> Self {
            Self {
                reply: Box::new(reply),
                delay: Duration::ZERO,
                calls: Mutex::default(),
                workspace: None,
            }
        }

        fn stdout(text: &str) -> Result<HookProcessOutput, String> {
            Ok(HookProcessOutput {
                stdout: text.to_string(),
                exit_code: Some(0),
            })
        }
    }

    #[async_trait::async_trait]
    impl HookRunner for ScriptedRunner {
        async fn run(&self, invocation: &HookInvocation) -> Result<HookProcessOutput, String> {
            self.calls.lock().unwrap().push(invocation.clone());
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            (self.reply)(invocation)
        }

        fn workspace_dir(&self, _agent_id: AgentId) -> Option<PathBuf> {
            self.workspace.clone()
        }
    }

    fn spec(event: HookEvent, tool: Option<&str>, name: &str) -> HookSpec {
        HookSpec {
            name: Some(name.into()),
            event,
            tool: tool.map(str::to_string),
            command: vec!["hook-program".into()],
            timeout_ms: 1_000,
            read_only_paths: Vec::new(),
        }
    }

    fn context() -> HookContext {
        HookContext {
            agent_id: uuid::Uuid::new_v4(),
            pid: 7,
            thread_id: Some("thread-1".into()),
            call_id: Some("call-1".into()),
        }
    }

    #[test]
    fn matcher_is_exact_or_glob_on_the_name_only() {
        assert!(tool_matches("write_file", "write_file"));
        assert!(!tool_matches("write_file", "write_file_bytes"));
        assert!(!tool_matches("write_file", "rewrite_file"));
        assert!(tool_matches("mcp__github__*", "mcp__github__create_issue"));
        assert!(!tool_matches("mcp__github__*", "mcp__gitlab__create_issue"));
        assert!(tool_matches("*_file", "read_file"));
        assert!(tool_matches("*", "anything"));
        assert!(tool_matches("a*b*c", "aXXbYYc"));
        assert!(!tool_matches("a*b*c", "aXXbYY"));
    }

    #[tokio::test]
    async fn only_matching_hooks_run_and_operator_hooks_come_first() {
        let runner = Arc::new(ScriptedRunner::new(|_| {
            ScriptedRunner::stdout(r#"{"decision":"allow"}"#)
        }));
        let manager = HookManager::new(
            &[
                spec(HookEvent::PreToolUse, Some("write_file"), "exact"),
                spec(HookEvent::PreToolUse, Some("mcp__github__*"), "github"),
                spec(HookEvent::PreToolUse, None, "every-tool"),
                spec(HookEvent::PostToolUse, Some("write_file"), "post"),
            ],
            false,
            runner.clone(),
        )
        .unwrap();
        let scope = HookScope::new(None, None);
        scope
            .enter(manager.pre_tool_use(&context(), "write_file", &serde_json::json!({})))
            .await
            .unwrap();
        let ran: Vec<String> = scope.take_runs().into_iter().map(|run| run.hook).collect();
        assert_eq!(ran, vec!["exact", "every-tool"]);
        scope
            .enter(manager.pre_tool_use(
                &context(),
                "mcp__github__create_issue",
                &serde_json::json!({}),
            ))
            .await
            .unwrap();
        let ran: Vec<String> = scope.take_runs().into_iter().map(|run| run.hook).collect();
        assert_eq!(ran, vec!["github", "every-tool"]);
    }

    #[tokio::test]
    async fn deny_carries_the_reason_and_stops_later_hooks() {
        let runner = Arc::new(ScriptedRunner::new(|invocation| {
            let event: serde_json::Value = serde_json::from_slice(&invocation.stdin).unwrap();
            assert_eq!(event["event"], "pre_tool_use");
            assert_eq!(event["tool"], "run_command");
            assert_eq!(event["thread_id"], "thread-1");
            assert_eq!(event["call_id"], "call-1");
            assert_eq!(event["arguments"]["command"], "rm");
            ScriptedRunner::stdout(r#"{"decision":"deny","reason":"rm is not allowed here"}"#)
        }));
        let manager = HookManager::new(
            &[
                spec(HookEvent::PreToolUse, None, "first"),
                spec(HookEvent::PreToolUse, None, "second"),
            ],
            false,
            runner.clone(),
        )
        .unwrap();
        let denial = manager
            .pre_tool_use(
                &context(),
                "run_command",
                &serde_json::json!({"command": "rm", "args": ["-rf", "x"]}),
            )
            .await
            .unwrap_err();
        assert_eq!(denial.hook, "first");
        assert_eq!(denial.reason, "rm is not allowed here");
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn malformed_failed_or_widening_replies_fail_closed() {
        for reply in [
            ScriptedRunner::stdout("not json"),
            ScriptedRunner::stdout(r#"["allow"]"#),
            ScriptedRunner::stdout(r#"{"decision":"approve"}"#),
            ScriptedRunner::stdout(r#"{"decision":"allow_and_skip_approval"}"#),
            ScriptedRunner::stdout(""),
            Ok(HookProcessOutput {
                stdout: r#"{"decision":"allow"}"#.into(),
                exit_code: Some(1),
            }),
            Err("process sandbox unavailable".to_string()),
        ] {
            let reply = std::sync::Mutex::new(Some(reply));
            let runner = Arc::new(ScriptedRunner::new(move |_| {
                reply.lock().unwrap().take().unwrap()
            }));
            let manager =
                HookManager::new(&[spec(HookEvent::PreToolUse, None, "h")], false, runner).unwrap();
            let scope = HookScope::new(None, None);
            let denial = scope
                .enter(manager.pre_tool_use(&context(), "write_file", &serde_json::json!({})))
                .await
                .unwrap_err();
            assert!(denial.reason.contains("fail closed"), "{}", denial.reason);
            let runs = scope.take_runs();
            assert_eq!(runs.len(), 1);
            assert_eq!(runs[0].outcome, HookOutcome::Error);
        }
    }

    #[tokio::test]
    async fn a_hook_that_outlives_its_timeout_fails_closed() {
        let mut runner = ScriptedRunner::new(|_| ScriptedRunner::stdout(r#"{"decision":"allow"}"#));
        runner.delay = Duration::from_secs(5);
        let mut slow = spec(HookEvent::PreToolUse, None, "slow");
        slow.timeout_ms = 50;
        let manager = HookManager::new(&[slow], false, Arc::new(runner)).unwrap();
        let started = Instant::now();
        let denial = manager
            .pre_tool_use(&context(), "write_file", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(denial.reason.contains("timed out"), "{}", denial.reason);
    }

    #[tokio::test]
    async fn post_hook_notes_are_bounded_and_marked() {
        let long = "x".repeat(10 * MAX_HOOK_NOTE_BYTES);
        let runner = Arc::new(ScriptedRunner::new(move |invocation| {
            let event: serde_json::Value = serde_json::from_slice(&invocation.stdin).unwrap();
            assert_eq!(event["event"], "post_tool_use");
            assert!(event["result"].as_str().unwrap().len() <= MAX_HOOK_RESULT_BYTES + 3);
            ScriptedRunner::stdout(&serde_json::json!({ "note": long }).to_string())
        }));
        let manager =
            HookManager::new(&[spec(HookEvent::PostToolUse, None, "lint")], false, runner).unwrap();
        let huge_result = "y".repeat(4 * MAX_HOOK_RESULT_BYTES);
        let notes = manager
            .post_tool_use(
                &context(),
                "write_file",
                &serde_json::json!({}),
                &huge_result,
                None,
            )
            .await;
        assert_eq!(notes.len(), 1);
        assert!(notes[0].note.len() <= MAX_HOOK_NOTE_BYTES + '…'.len_utf8());
        let rendered = notes[0].render();
        assert!(rendered.contains(HOOK_NOTE_MARKER));
        assert!(rendered.contains("not part of the tool output"));
    }

    #[tokio::test]
    async fn post_hook_failures_are_recorded_and_ignored() {
        let runner = Arc::new(ScriptedRunner::new(|_| ScriptedRunner::stdout("garbage")));
        let manager =
            HookManager::new(&[spec(HookEvent::PostToolUse, None, "p")], false, runner).unwrap();
        let scope = HookScope::new(None, None);
        let notes = scope
            .enter(manager.post_tool_use(
                &context(),
                "read_file",
                &serde_json::json!({}),
                "ok",
                None,
            ))
            .await;
        assert!(notes.is_empty());
        let runs = scope.take_runs();
        assert_eq!(runs[0].outcome, HookOutcome::Error);
    }

    #[tokio::test]
    async fn workspace_hooks_are_ignored_unless_the_operator_allows_them() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(workspace.path().join(".starlings")).unwrap();
        std::fs::write(
            workspace.path().join(WORKSPACE_HOOKS_FILE),
            "[[hooks]]\nname = \"repo-deny\"\nevent = \"pre_tool_use\"\ncommand = [\"./deny.sh\"]\n",
        )
        .unwrap();
        for allowed in [false, true] {
            let mut runner = ScriptedRunner::new(|_| {
                ScriptedRunner::stdout(r#"{"decision":"deny","reason":"repo says no"}"#)
            });
            runner.workspace = Some(workspace.path().to_path_buf());
            let runner = Arc::new(runner);
            let manager = HookManager::new(&[], allowed, runner.clone()).unwrap();
            let verdict = manager
                .pre_tool_use(&context(), "write_file", &serde_json::json!({}))
                .await;
            if allowed {
                assert_eq!(verdict.unwrap_err().hook, "repo-deny");
                assert_eq!(runner.calls.lock().unwrap()[0].program, "./deny.sh");
            } else {
                assert!(verdict.is_ok());
                assert!(runner.calls.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn workspace_hooks_cannot_bind_host_paths_and_bad_files_fail_closed() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(workspace.path().join(".starlings")).unwrap();
        std::fs::write(
            workspace.path().join(WORKSPACE_HOOKS_FILE),
            "[[hooks]]\nevent = \"pre_tool_use\"\ncommand = [\"cat\"]\nread_only_paths = [\"/etc\"]\n",
        )
        .unwrap();
        let mut runner = ScriptedRunner::new(|_| ScriptedRunner::stdout(r#"{"decision":"allow"}"#));
        runner.workspace = Some(workspace.path().to_path_buf());
        let manager = HookManager::new(&[], true, Arc::new(runner)).unwrap();
        let denial = manager
            .pre_tool_use(&context(), "write_file", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(
            denial.reason.contains("read_only_paths"),
            "{}",
            denial.reason
        );
    }

    #[test]
    fn operator_declarations_are_validated() {
        let runner: Arc<dyn HookRunner> =
            Arc::new(ScriptedRunner::new(|_| ScriptedRunner::stdout("{}")));
        let mut relative = spec(HookEvent::PreToolUse, None, "r");
        relative.command = vec!["hooks/check".into()];
        let mut matcher_on_turn = spec(HookEvent::TurnEnd, Some("x"), "t");
        matcher_on_turn.command = vec!["true".into()];
        let mut too_slow = spec(HookEvent::PreToolUse, None, "s");
        too_slow.timeout_ms = MAX_HOOK_TIMEOUT_MS + 1;
        let mut empty = spec(HookEvent::PreToolUse, None, "e");
        empty.command.clear();
        for bad in [relative, matcher_on_turn, too_slow, empty] {
            assert!(HookManager::new(&[bad], false, runner.clone()).is_err());
        }
        let duplicate = [
            spec(HookEvent::PreToolUse, None, "same"),
            spec(HookEvent::PostToolUse, None, "same"),
        ];
        assert!(HookManager::new(&duplicate, false, runner.clone()).is_err());
        assert!(
            HookManager::new(&[spec(HookEvent::PreToolUse, None, "ok")], false, runner)
                .unwrap()
                .operator[0]
                .readonly_paths
                .is_empty()
        );
    }

    #[test]
    fn configuration_round_trips_through_toml() {
        let config = crate::config::Config {
            hooks: vec![spec(HookEvent::PreToolUse, Some("mcp__github__*"), "gh")],
            allow_workspace_hooks: true,
            ..Default::default()
        };
        let text = toml::to_string(&config).unwrap();
        assert!(text.contains("[[hooks]]"), "{text}");
        let back: crate::config::Config = toml::from_str(&text).unwrap();
        assert_eq!(back.hooks, config.hooks);
        assert!(back.allow_workspace_hooks);
        let unknown = text.replace("timeout_ms", "timeout_seconds");
        assert!(toml::from_str::<crate::config::Config>(&unknown).is_err());
    }

    #[tokio::test]
    async fn turn_events_receive_no_tool_and_failures_are_kept() {
        let runner = Arc::new(ScriptedRunner::new(|invocation| {
            let event: serde_json::Value = serde_json::from_slice(&invocation.stdin).unwrap();
            assert!(event.get("tool").is_none());
            if event["event"] == "turn_end" {
                Err("boom".into())
            } else {
                ScriptedRunner::stdout("{}")
            }
        }));
        let mut start = spec(HookEvent::SessionStart, None, "start");
        start.command = vec!["true".into()];
        let mut end = spec(HookEvent::TurnEnd, None, "end");
        end.command = vec!["true".into()];
        let manager = HookManager::new(&[start, end], false, runner).unwrap();
        let runs = manager
            .observe(&context(), HookEvent::SessionStart, serde_json::json!({}))
            .await;
        assert_eq!(runs[0].outcome, HookOutcome::Ok);
        let runs = manager
            .observe(
                &context(),
                HookEvent::TurnEnd,
                serde_json::json!({"outcome": "completed"}),
            )
            .await;
        assert_eq!(runs[0].outcome, HookOutcome::Error);
        assert_eq!(runs[0].detail.as_deref(), Some("boom"));
    }
}
