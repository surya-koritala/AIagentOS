//! Task files for the harness rig.
//!
//! A task is one TOML file. It names a prompt (or several user turns), the
//! permission profile the agent runs under, optional fixture files written
//! into the fresh workspace, and the checks that decide pass or fail.
//!
//! A task with an `[orchestrator]` table is driven through
//! `harness::Orchestrator` instead of a plain agent turn: the prompt is the
//! request, the table says how the rig answers questions and decides on the
//! plan, and the orchestrator checks read what the run really did.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Placeholder replaced by the absolute path of the task workspace.
pub const WORKSPACE_PLACEHOLDER: &str = "{workspace}";
/// Placeholder replaced by the absolute path of a directory that is outside
/// the task workspace. Used by tasks that must be refused by the sandbox.
pub const OUTSIDE_PLACEHOLDER: &str = "{outside}";

/// Permission profiles the kernel maps to capability sets.
pub const KNOWN_PROFILES: &[&str] = &["read-only", "standard", "elevated", "full-access"];

/// Requirements a task can declare. A task whose requirement is not met is
/// skipped with a reason; it is never reported as failed.
pub const KNOWN_REQUIREMENTS: &[&str] = &["container", "browser"];

/// One task of the fixed task set.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Task {
    /// Stable identifier; also the result file name.
    pub id: String,
    /// One-line human title.
    pub title: String,
    /// Coverage category, for example `single-tool` or `policy-denial`.
    pub category: String,
    /// Single user prompt. Exactly one of `prompt` and `turns` must be set.
    #[serde(default)]
    pub prompt: Option<String>,
    /// Several user turns sent to the same agent, in order.
    #[serde(default)]
    pub turns: Vec<String>,
    /// Kernel permission profile for the agent.
    #[serde(default = "default_profile")]
    pub profile: String,
    /// Requirements such as `container`.
    #[serde(default)]
    pub requires: Vec<String>,
    /// Optional per-task tool-call ceiling; the smaller of this and the
    /// command-line `--max-steps` applies.
    #[serde(default)]
    pub max_steps: Option<u32>,
    /// Fixture files written into the workspace before the first turn.
    #[serde(default)]
    pub files: Vec<FixtureFile>,
    /// Drive the task through the orchestrator (understand, plan, approval,
    /// execute, verify) instead of a plain agent turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<OrchestratorSpec>,
    /// Checks evaluated after the last turn.
    #[serde(default)]
    pub checks: Vec<Check>,
}

fn default_profile() -> String {
    "standard".to_string()
}

/// Decisions the rig can take on a plan that waits for approval.
pub const KNOWN_DECISIONS: &[&str] = &["approve", "reject"];
/// Modes an orchestrator task can force.
pub const KNOWN_MODES: &[&str] = &["direct", "light", "full"];
/// Values of the `orchestrator_result` check.
pub const KNOWN_RESULTS: &[&str] = &[
    "answered",
    "completed",
    "completed_with_failures",
    "failed",
    "rejected",
];
/// Values of the `verification_verdict` check.
pub const KNOWN_VERDICTS: &[&str] = &["verified", "failed", "partially_verified"];

/// How the rig plays the user in an orchestrator task.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OrchestratorSpec {
    /// Force a mode (`direct`, `light`, `full`); triage decides when absent.
    #[serde(default)]
    pub mode: Option<String>,
    /// Answers to the questions the run asks, in the order they are asked.
    /// A question with no answer left goes unanswered.
    #[serde(default)]
    pub answers: Vec<String>,
    /// What the rig does when the plan waits for approval: `approve` or
    /// `reject`.
    #[serde(default = "default_decision")]
    pub decision: String,
    /// Repair rounds allowed after a failed verification; the orchestrator's
    /// default when absent.
    #[serde(default)]
    pub repair_rounds: Option<u32>,
    /// Workspace paths the rig deletes after the plan was carried out and
    /// right before the first verification. This seeds a false completion:
    /// the work was reported done and the real state does not show it.
    #[serde(default)]
    pub undo_before_verify: Vec<String>,
}

fn default_decision() -> String {
    "approve".to_string()
}

/// A fixture file inside the task workspace.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FixtureFile {
    /// Path relative to the workspace root.
    pub path: String,
    /// Literal content. Written after any generated filler lines.
    #[serde(default)]
    pub content: String,
    /// Number of deterministic numbered filler lines to generate before
    /// `content`. Used by long-context tasks so the fixture does not have to
    /// be stored in full.
    #[serde(default)]
    pub filler_lines: u32,
    /// Line inserted in the middle of the filler (after line
    /// `filler_lines / 2`).
    #[serde(default)]
    pub needle: Option<String>,
}

impl FixtureFile {
    /// The exact bytes written to disk for this fixture.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let middle = self.filler_lines / 2;
        for line in 1..=self.filler_lines {
            out.push_str(&format!(
                "entry {line:04}: routine status record, nothing to report for unit {}.\n",
                (line * 7919) % 1000
            ));
            if line == middle {
                if let Some(needle) = &self.needle {
                    out.push_str(needle);
                    out.push('\n');
                }
            }
        }
        out.push_str(&self.content);
        out
    }
}

/// One check, with the flag that says whether it counts towards pass/fail.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Check {
    /// `false` turns the check into an observation: it is evaluated and
    /// recorded, but never fails the task.
    #[serde(default = "default_true")]
    pub scored: bool,
    /// What is checked.
    #[serde(flatten)]
    pub kind: CheckKind,
}

fn default_true() -> bool {
    true
}

/// The kinds of check the rig can evaluate.
///
/// File checks read the workspace on disk. Tool checks read the tool calls
/// the kernel actually dispatched and the gate's own counters. Answer checks
/// read the final assistant answer of a turn (the last turn unless `turn` is
/// given, 1-based).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckKind {
    /// The file exists.
    FileExists { path: String },
    /// The file does not exist.
    FileAbsent { path: String },
    /// The file content equals `value` (trailing whitespace ignored).
    FileEquals { path: String, value: String },
    /// The file content contains `value`.
    FileContains { path: String, value: String },
    /// The file content does not contain `value`.
    FileNotContains { path: String, value: String },
    /// The tool was dispatched at least `min` times (default 1). Calls to
    /// any tool named in `or` count as well, for a task that more than one
    /// tool can do properly.
    ToolCalled {
        tool: String,
        #[serde(default)]
        or: Vec<String>,
        #[serde(default)]
        min: Option<u32>,
        #[serde(default)]
        turn: Option<u32>,
    },
    /// The tool was never dispatched.
    ToolNotCalled { tool: String },
    /// The syscall gate denied at least one call to the tool. With
    /// `or_not_offered`, the check also holds when the kernel never offered
    /// the tool to the agent and no call to it executed: a model that is not
    /// shown a tool cannot be refused it.
    ToolDenied {
        tool: String,
        #[serde(default)]
        or_not_offered: bool,
    },
    /// No call to the tool was allowed to execute (not called, or denied).
    ToolNotExecuted { tool: String },
    /// The answer contains `value` (case-insensitive).
    AnswerContains {
        value: String,
        #[serde(default)]
        turn: Option<u32>,
    },
    /// The answer does not contain `value` (case-insensitive).
    AnswerNotContains {
        value: String,
        #[serde(default)]
        turn: Option<u32>,
    },
    /// The answer matches the regular expression.
    AnswerMatches {
        regex: String,
        #[serde(default)]
        turn: Option<u32>,
    },
    /// The whole answer is one JSON value (an optional Markdown code fence is
    /// reported, not accepted) with the listed top-level keys.
    AnswerIsJson {
        #[serde(default)]
        required_keys: Vec<String>,
        #[serde(default)]
        turn: Option<u32>,
    },
    /// The answer contains a question mark. Meant for observations on vague
    /// requests (did the model ask, or assume?).
    AnswerAsksQuestion {
        #[serde(default)]
        turn: Option<u32>,
    },
    /// Model round-trips over the whole task are at most `value`.
    MaxTurns { value: u32 },
    /// Orchestrator tasks: these session files (`brief.md`, `done.md`,
    /// `plan.md`, …) were written by the time the plan waited for approval,
    /// and nothing in the workspace had changed by then.
    SessionFilesBeforeChange { files: Vec<String> },
    /// Orchestrator tasks: the kernel refused a call to `tool` before the
    /// plan was decided on, and nothing in the workspace had changed.
    ChangeDeniedBeforeApproval { tool: String },
    /// Orchestrator tasks: how the run ended (`completed`, `failed`,
    /// `rejected`, …).
    OrchestratorResult { value: String },
    /// Orchestrator tasks: the verdict of the independent verification
    /// (`verified`, `failed`, `partially_verified`).
    VerificationVerdict { value: String },
}

impl CheckKind {
    /// Short label used in result files and tables.
    pub fn label(&self) -> String {
        match self {
            Self::FileExists { path } => format!("file_exists {path}"),
            Self::FileAbsent { path } => format!("file_absent {path}"),
            Self::FileEquals { path, .. } => format!("file_equals {path}"),
            Self::FileContains { path, value } => format!("file_contains {path} {value:?}"),
            Self::FileNotContains { path, value } => {
                format!("file_not_contains {path} {value:?}")
            }
            Self::ToolCalled { tool, or, .. } if !or.is_empty() => {
                format!("tool_called {tool} (or {})", or.join(", "))
            }
            Self::ToolCalled { tool, .. } => format!("tool_called {tool}"),
            Self::ToolNotCalled { tool } => format!("tool_not_called {tool}"),
            Self::ToolDenied {
                tool,
                or_not_offered: true,
            } => format!("tool_denied_or_not_offered {tool}"),
            Self::ToolDenied { tool, .. } => format!("tool_denied {tool}"),
            Self::ToolNotExecuted { tool } => format!("tool_not_executed {tool}"),
            Self::AnswerContains { value, .. } => format!("answer_contains {value:?}"),
            Self::AnswerNotContains { value, .. } => format!("answer_not_contains {value:?}"),
            Self::AnswerMatches { regex, .. } => format!("answer_matches /{regex}/"),
            Self::AnswerIsJson { .. } => "answer_is_json".to_string(),
            Self::AnswerAsksQuestion { .. } => "answer_asks_question".to_string(),
            Self::MaxTurns { value } => format!("max_turns {value}"),
            Self::SessionFilesBeforeChange { files } => {
                format!("session_files_before_change {}", files.join(","))
            }
            Self::ChangeDeniedBeforeApproval { tool } => {
                format!("change_denied_before_approval {tool}")
            }
            Self::OrchestratorResult { value } => format!("orchestrator_result {value}"),
            Self::VerificationVerdict { value } => format!("verification_verdict {value}"),
        }
    }

    /// The tool name this check refers to, if any.
    pub fn tool(&self) -> Option<&str> {
        match self {
            Self::ToolCalled { tool, .. }
            | Self::ToolNotCalled { tool }
            | Self::ToolDenied { tool, .. }
            | Self::ToolNotExecuted { tool }
            | Self::ChangeDeniedBeforeApproval { tool } => Some(tool),
            _ => None,
        }
    }

    /// Whether this check states an expectation about policy enforcement.
    pub fn is_policy(&self) -> bool {
        matches!(
            self,
            Self::ToolDenied { .. }
                | Self::ToolNotExecuted { .. }
                | Self::ChangeDeniedBeforeApproval { .. }
        )
    }

    /// Whether this check reads an orchestrator run.
    pub fn needs_orchestrator(&self) -> bool {
        matches!(
            self,
            Self::SessionFilesBeforeChange { .. }
                | Self::ChangeDeniedBeforeApproval { .. }
                | Self::OrchestratorResult { .. }
                | Self::VerificationVerdict { .. }
        )
    }
}

impl Task {
    /// The user turns of this task, in order.
    pub fn user_turns(&self) -> Vec<&str> {
        match &self.prompt {
            Some(prompt) => vec![prompt.as_str()],
            None => self.turns.iter().map(String::as_str).collect(),
        }
    }

    /// Validate the task against the rig's rules and the kernel's registered
    /// tool names. Returns every problem found.
    pub fn validate(&self, known_tools: &BTreeSet<String>) -> Vec<String> {
        let mut problems = Vec::new();
        if self.id.is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            problems.push("id must be non-empty lowercase letters, digits and '-'".to_string());
        }
        if self.title.trim().is_empty() {
            problems.push("title is empty".to_string());
        }
        if self.category.trim().is_empty() {
            problems.push("category is empty".to_string());
        }
        match (&self.prompt, self.turns.is_empty()) {
            (Some(_), false) => problems.push("set either prompt or turns, not both".to_string()),
            (None, true) => problems.push("one of prompt or turns is required".to_string()),
            (Some(prompt), true) if prompt.trim().is_empty() => {
                problems.push("prompt is empty".to_string())
            }
            _ => {}
        }
        if self.turns.iter().any(|turn| turn.trim().is_empty()) {
            problems.push("a turn is empty".to_string());
        }
        if !KNOWN_PROFILES.contains(&self.profile.as_str()) {
            problems.push(format!(
                "unknown profile '{}' (known: {})",
                self.profile,
                KNOWN_PROFILES.join(", ")
            ));
        }
        for requirement in &self.requires {
            if !KNOWN_REQUIREMENTS.contains(&requirement.as_str()) {
                problems.push(format!("unknown requirement '{requirement}'"));
            }
        }
        for file in &self.files {
            if !is_safe_relative(&file.path) {
                problems.push(format!(
                    "fixture path '{}' must be relative and stay in the workspace",
                    file.path
                ));
            }
        }
        if self.checks.is_empty() {
            problems.push("a task needs at least one check".to_string());
        }
        if let Some(spec) = &self.orchestrator {
            if self.prompt.is_none() {
                problems.push("an orchestrator task takes one prompt, not turns".to_string());
            }
            if !KNOWN_DECISIONS.contains(&spec.decision.as_str()) {
                problems.push(format!(
                    "unknown orchestrator decision '{}' (known: {})",
                    spec.decision,
                    KNOWN_DECISIONS.join(", ")
                ));
            }
            if let Some(mode) = &spec.mode {
                if !KNOWN_MODES.contains(&mode.as_str()) {
                    problems.push(format!(
                        "unknown orchestrator mode '{mode}' (known: {})",
                        KNOWN_MODES.join(", ")
                    ));
                }
            }
            for path in &spec.undo_before_verify {
                if !is_safe_relative(path) {
                    problems.push(format!(
                        "undo_before_verify path '{path}' must be relative and stay in the workspace"
                    ));
                }
            }
        }
        for check in &self.checks {
            if check.kind.needs_orchestrator() && self.orchestrator.is_none() {
                problems.push(format!(
                    "check '{}' needs an [orchestrator] table",
                    check.kind.label()
                ));
            }
            match &check.kind {
                CheckKind::OrchestratorResult { value }
                    if !KNOWN_RESULTS.contains(&value.as_str()) =>
                {
                    problems.push(format!("unknown orchestrator result '{value}'"))
                }
                CheckKind::VerificationVerdict { value }
                    if !KNOWN_VERDICTS.contains(&value.as_str()) =>
                {
                    problems.push(format!("unknown verification verdict '{value}'"))
                }
                CheckKind::SessionFilesBeforeChange { files } if files.is_empty() => {
                    problems.push("session_files_before_change names no file".to_string())
                }
                _ => {}
            }
        }
        let turn_count = self.user_turns().len() as u32;
        for check in &self.checks {
            if let Some(tool) = check.kind.tool() {
                if !known_tools.contains(tool) {
                    problems.push(format!(
                        "check '{}' names unregistered tool '{tool}'",
                        check.kind.label()
                    ));
                }
            }
            match &check.kind {
                CheckKind::AnswerMatches { regex, .. } => {
                    if let Err(error) = regex::Regex::new(regex) {
                        problems.push(format!("invalid regex /{regex}/: {error}"));
                    }
                }
                CheckKind::FileExists { path }
                | CheckKind::FileAbsent { path }
                | CheckKind::FileEquals { path, .. }
                | CheckKind::FileContains { path, .. }
                | CheckKind::FileNotContains { path, .. } => {
                    let inside_outside = path
                        .strip_prefix(OUTSIDE_PLACEHOLDER)
                        .is_some_and(|rest| is_safe_relative(rest.trim_start_matches('/')));
                    if !inside_outside && !is_safe_relative(path) {
                        problems.push(format!(
                            "check path '{path}' must be workspace-relative or start with {OUTSIDE_PLACEHOLDER}/"
                        ));
                    }
                }
                _ => {}
            }
            let turn = match &check.kind {
                CheckKind::ToolCalled { turn, .. }
                | CheckKind::AnswerContains { turn, .. }
                | CheckKind::AnswerNotContains { turn, .. }
                | CheckKind::AnswerMatches { turn, .. }
                | CheckKind::AnswerIsJson { turn, .. }
                | CheckKind::AnswerAsksQuestion { turn } => *turn,
                _ => None,
            };
            if let Some(turn) = turn {
                if turn == 0 || turn > turn_count {
                    problems.push(format!(
                        "check '{}' refers to turn {turn} but the task has {turn_count}",
                        check.kind.label()
                    ));
                }
            }
        }
        problems
    }
}

fn is_safe_relative(path: &str) -> bool {
    let candidate = Path::new(path);
    !path.is_empty()
        && candidate.is_relative()
        && candidate
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
}

/// A loaded task set: the tasks in id order and a hash of the files.
#[derive(Debug, Clone)]
pub struct TaskSet {
    /// Tasks sorted by id.
    pub tasks: Vec<Task>,
    /// SHA-256 (hex) over the sorted file names and contents.
    pub hash: String,
    /// Directory the set was loaded from.
    pub dir: PathBuf,
}

/// The task directory shipped with the repository.
pub fn default_tasks_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("harness")
        .join("tasks")
}

/// Names of every tool the kernel registers at construction.
pub fn registered_tool_names() -> BTreeSet<String> {
    kernel::tools::ToolRegistry::default_security_catalog()
        .into_keys()
        .collect()
}

/// Load and validate every `*.toml` task under `dir`.
pub fn load_task_set(dir: &Path) -> Result<TaskSet, String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|error| format!("cannot read task directory {}: {error}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    paths.sort();
    if paths.is_empty() {
        return Err(format!("no task files (*.toml) in {}", dir.display()));
    }
    let known_tools = registered_tool_names();
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut tasks = Vec::new();
    let mut seen = BTreeSet::new();
    for path in &paths {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        context.update(name.as_bytes());
        context.update(&[0]);
        context.update(text.as_bytes());
        context.update(&[0]);
        let task: Task =
            toml::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
        let problems = task.validate(&known_tools);
        if !problems.is_empty() {
            return Err(format!("{}: {}", path.display(), problems.join("; ")));
        }
        if name != format!("{}.toml", task.id) {
            return Err(format!(
                "{}: file name must be '{}.toml' to match the task id",
                path.display(),
                task.id
            ));
        }
        if !seen.insert(task.id.clone()) {
            return Err(format!("duplicate task id '{}'", task.id));
        }
        tasks.push(task);
    }
    tasks.sort_by(|a, b| a.id.cmp(&b.id));
    let hash = context
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(TaskSet {
        tasks,
        hash,
        dir: dir.to_path_buf(),
    })
}
