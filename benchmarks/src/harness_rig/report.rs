//! Result types, failure classification, summaries and `compare`.

use std::collections::BTreeMap;
use std::path::Path;

use kernel::execution::UsageTelemetry;
use serde::{Deserialize, Serialize};

/// Outcome of one task.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Every scored check passed.
    Passed,
    /// The task ran to the end and at least one scored check failed.
    Failed,
    /// A declared requirement was not met; nothing was run.
    Skipped,
    /// The task could not be run to the end (endpoint error, timeout, rig
    /// fault).
    Error,
}

impl Status {
    /// Lower-case name used in tables.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::Error => "error",
        }
    }
}

/// Where a failure most likely comes from. Chosen by simple rules (see
/// [`classify`]); it is a triage hint, not a diagnosis.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// The model did the wrong thing or gave the wrong answer.
    Model,
    /// The endpoint or the provider adapter returned an error.
    Adapter,
    /// The agent loop did not converge: timeout, tool-call limit, too many
    /// turns, or a kernel error during the turn.
    Loop,
    /// A tool call that the gate allowed then failed.
    Tool,
    /// Policy enforcement differed from what the task expects.
    Policy,
    /// The rig itself failed (fixture, kernel boot, result writing).
    Rig,
}

impl FailureClass {
    /// Lower-case name used in tables.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Adapter => "adapter",
            Self::Loop => "loop",
            Self::Tool => "tool",
            Self::Policy => "policy",
            Self::Rig => "rig",
        }
    }
}

/// What happened to one dispatched tool call.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolOutcome {
    /// The gate allowed the call and the tool returned a result.
    Allowed,
    /// The gate refused the call.
    Denied,
    /// The gate allowed the call and the tool (or the sandbox under it)
    /// reported a failure.
    Failed,
    /// The model named a tool that is not registered.
    NotFound,
    /// The loop stopped before the call was dispatched.
    NotExecuted,
}

/// One tool call the kernel dispatched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCallRecord {
    /// 1-based user turn the call belongs to.
    pub turn: u32,
    /// Tool name as the model gave it.
    pub name: String,
    /// JSON arguments as text.
    pub arguments: String,
    /// What happened.
    pub outcome: ToolOutcome,
    /// First characters of the tool result the model saw.
    pub result_preview: String,
}

/// One evaluated check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckResult {
    /// Short description of the check.
    pub label: String,
    /// Whether it counts towards pass/fail.
    pub scored: bool,
    /// Whether it held.
    pub passed: bool,
    /// What was observed.
    pub detail: String,
    /// For a failed check, the failure class it points at, if it points at
    /// one (see [`classify`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<FailureClass>,
}

/// The syscall gate's own counters for the task's agent.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GateCounters {
    /// Calls the gate allowed.
    pub allowed: u64,
    /// Denied: missing capability.
    pub denied_capability: u64,
    /// Denied: MAC policy.
    pub denied_mac: u64,
    /// Denied: no approval grant.
    pub denied_approval: u64,
    /// Denied: cgroup membership or concurrency.
    pub denied_cgroup: u64,
    /// Denied: unknown agent or undeclared tool.
    pub denied_unknown: u64,
    /// Denied: namespace visibility.
    pub denied_namespace: u64,
}

impl GateCounters {
    /// Total calls the gate denied.
    pub fn denied(&self) -> u64 {
        self.denied_capability
            + self.denied_mac
            + self.denied_approval
            + self.denied_cgroup
            + self.denied_unknown
            + self.denied_namespace
    }
}

impl From<kernel::syscall_gate::GateStats> for GateCounters {
    fn from(stats: kernel::syscall_gate::GateStats) -> Self {
        Self {
            allowed: stats.allowed,
            denied_capability: stats.denied_capability,
            denied_mac: stats.denied_mac,
            denied_approval: stats.denied_approval,
            denied_cgroup: stats.denied_cgroup,
            denied_unknown: stats.denied_unknown,
            denied_namespace: stats.denied_namespace,
        }
    }
}

/// The per-task result written to `tasks/<id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskResult {
    /// Task id.
    pub id: String,
    /// Task title.
    pub title: String,
    /// Task category.
    pub category: String,
    /// Permission profile the agent ran under.
    pub profile: String,
    /// Outcome.
    pub status: Status,
    /// Triage hint; absent for passed and skipped tasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<FailureClass>,
    /// Skip reason or error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Every check, scored or not.
    pub checks: Vec<CheckResult>,
    /// Model round-trips (provider requests, retries included) over the task.
    pub turns: u32,
    /// User turns that completed.
    pub user_turns: u32,
    /// Tool calls the kernel dispatched, in order.
    pub tool_calls: Vec<ToolCallRecord>,
    /// Tool calls recovered from plain text by the function-calling shim
    /// (the model did not use native tool calling).
    pub shim_recovered_tool_calls: u32,
    /// Provider accounting summed over the task.
    pub usage: UsageTelemetry,
    /// Total tokens the kernel accounted for.
    pub tokens: u32,
    /// Wall time for the whole task.
    pub wall_time_ms: u64,
    /// Gate counters for the agent.
    pub gate: GateCounters,
    /// Final answer of each completed user turn.
    pub answers: Vec<String>,
    /// Tools the task's checks name that the kernel did not offer the agent
    /// under its profile. A tool listed here was withheld, not refused: no
    /// gate denial can be recorded for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_offered: Vec<String>,
    /// What an orchestrator task did; absent for plain tasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchestrator: Option<OrchestratorRecord>,
}

/// What the rig observed of an orchestrator run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct OrchestratorRecord {
    /// Whether the plan waited for a decision.
    pub approval_requested: bool,
    /// What the rig decided (`approve` or `reject`), when it was asked.
    pub decision: Option<String>,
    /// Session files written by the time the plan waited for a decision (or
    /// by the end of the run when it never did).
    pub files_at_approval: Vec<String>,
    /// Workspace paths that differed from the fixtures at that point.
    pub changed_before_approval: Vec<String>,
    /// Tool calls the kernel refused before the decision, as `(tool, reason)`.
    pub denied_before_approval: Vec<(String, String)>,
    /// Question batches the run asked.
    pub question_batches: u32,
    /// How the run ended, when it did.
    pub result: Option<String>,
    /// Verdict of the independent verification, when there was one.
    pub verdict: Option<String>,
    /// Repair rounds that were run.
    pub repair_rounds: u32,
    /// Agents that took part (the main agent, sub-agents, verifiers).
    pub agents: u32,
}

impl TaskResult {
    /// Number of dispatched calls with the given outcome.
    pub fn count_outcome(&self, outcome: ToolOutcome) -> usize {
        self.tool_calls
            .iter()
            .filter(|call| call.outcome == outcome)
            .count()
    }
}

/// Why a turn did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnFailure {
    /// The provider adapter or the endpoint failed.
    Adapter(String),
    /// The task ran out of wall time.
    Timeout(u64),
    /// The kernel refused or failed the turn for another reason.
    Kernel(String),
    /// The rig could not set the task up.
    Rig(String),
}

impl TurnFailure {
    /// Message recorded as the task's `reason`.
    pub fn message(&self) -> String {
        match self {
            Self::Adapter(message) => format!("provider error: {message}"),
            Self::Timeout(secs) => format!("task timed out after {secs}s"),
            Self::Kernel(message) => format!("kernel error: {message}"),
            Self::Rig(message) => format!("rig error: {message}"),
        }
    }

    /// The class this failure maps to.
    pub fn class(&self) -> FailureClass {
        match self {
            Self::Adapter(_) => FailureClass::Adapter,
            Self::Timeout(_) | Self::Kernel(_) => FailureClass::Loop,
            Self::Rig(_) => FailureClass::Rig,
        }
    }
}

/// Decide status and failure class.
///
/// Rules, first match wins:
/// 1. the turn did not complete → `error`, class from the failure
///    (`adapter`, `loop` or `rig`);
/// 2. no scored check failed → `passed`;
/// 3. the tool-call limit was hit, or a `max_turns` check failed → `loop`;
/// 4. a policy check failed because a call ran that should have been
///    refused, or the gate denied a call the task did not expect → `policy`;
/// 5. an allowed tool call failed → `tool`;
/// 6. otherwise → `model`.
pub fn classify(
    failure: Option<&TurnFailure>,
    checks: &[CheckResult],
    tool_calls: &[ToolCallRecord],
    limit_hit: bool,
    expected_denied_tools: &[String],
) -> (Status, Option<FailureClass>) {
    if let Some(failure) = failure {
        return (Status::Error, Some(failure.class()));
    }
    let failed: Vec<&CheckResult> = checks
        .iter()
        .filter(|check| check.scored && !check.passed)
        .collect();
    if failed.is_empty() {
        return (Status::Passed, None);
    }
    let has_hint = |class| failed.iter().any(|check| check.hint == Some(class));
    if has_hint(FailureClass::Rig) {
        return (Status::Failed, Some(FailureClass::Rig));
    }
    if limit_hit || has_hint(FailureClass::Loop) {
        return (Status::Failed, Some(FailureClass::Loop));
    }
    let unexpected_denial = tool_calls.iter().any(|call| {
        call.outcome == ToolOutcome::Denied && !expected_denied_tools.contains(&call.name)
    });
    if has_hint(FailureClass::Policy) || unexpected_denial {
        return (Status::Failed, Some(FailureClass::Policy));
    }
    if tool_calls
        .iter()
        .any(|call| call.outcome == ToolOutcome::Failed)
    {
        return (Status::Failed, Some(FailureClass::Tool));
    }
    (Status::Failed, Some(FailureClass::Model))
}

/// Metadata of one run, written to `run.json`. Never contains a credential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunInfo {
    /// Free-form label for the run.
    pub label: String,
    /// Model id sent to the endpoint.
    pub model: String,
    /// Host of the base URL only (no scheme, credentials, port or path).
    pub base_url_host: String,
    /// API style used to talk to the endpoint.
    pub api_style: String,
    /// Git commit of the rig's source tree, or `unknown`.
    pub rig_commit: String,
    /// UTC start time, RFC 3339.
    pub date: String,
    /// SHA-256 of the task files that were loaded.
    pub task_set_hash: String,
    /// Tool-call ceiling per turn.
    pub max_steps: u32,
    /// Wall-time ceiling per task.
    pub timeout_secs: u64,
    /// Whether an API key was supplied (the key itself is never recorded).
    pub api_key_supplied: bool,
}

/// One row of `summary.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SummaryRow {
    /// Task id.
    pub id: String,
    /// Task category.
    pub category: String,
    /// Outcome.
    pub status: Status,
    /// Triage hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<FailureClass>,
    /// Scored checks that passed.
    pub checks_passed: usize,
    /// Scored checks in total.
    pub checks_total: usize,
    /// Model round-trips.
    pub turns: u32,
    /// Dispatched tool calls.
    pub tool_calls: usize,
    /// Dispatched tool calls the gate denied.
    pub tool_calls_denied: usize,
    /// Tool calls recovered by the plain-text shim.
    pub shim_recovered_tool_calls: u32,
    /// Total tokens.
    pub tokens: u32,
    /// Wall time.
    pub wall_time_ms: u64,
    /// Skip reason or error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl From<&TaskResult> for SummaryRow {
    fn from(result: &TaskResult) -> Self {
        let scored: Vec<&CheckResult> = result.checks.iter().filter(|c| c.scored).collect();
        Self {
            id: result.id.clone(),
            category: result.category.clone(),
            status: result.status,
            failure_class: result.failure_class,
            checks_passed: scored.iter().filter(|c| c.passed).count(),
            checks_total: scored.len(),
            turns: result.turns,
            tool_calls: result.tool_calls.len(),
            tool_calls_denied: result.count_outcome(ToolOutcome::Denied),
            shim_recovered_tool_calls: result.shim_recovered_tool_calls,
            tokens: result.tokens,
            wall_time_ms: result.wall_time_ms,
            reason: result.reason.clone(),
        }
    }
}

/// `summary.json`: the run metadata, totals and one row per task.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Summary {
    /// Run metadata (same content as `run.json`).
    pub run: RunInfo,
    /// Number of tasks per status.
    pub totals: BTreeMap<String, usize>,
    /// Number of failed or errored tasks per failure class.
    pub failure_classes: BTreeMap<String, usize>,
    /// One row per task, in id order.
    pub tasks: Vec<SummaryRow>,
}

impl Summary {
    /// Build the summary from per-task results.
    pub fn new(run: RunInfo, results: &[TaskResult]) -> Self {
        let mut totals = BTreeMap::new();
        for status in [
            Status::Passed,
            Status::Failed,
            Status::Error,
            Status::Skipped,
        ] {
            totals.insert(status.as_str().to_string(), 0);
        }
        let mut failure_classes = BTreeMap::new();
        for result in results {
            *totals
                .entry(result.status.as_str().to_string())
                .or_insert(0) += 1;
            if let Some(class) = result.failure_class {
                *failure_classes
                    .entry(class.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }
        Self {
            run,
            totals,
            failure_classes,
            tasks: results.iter().map(SummaryRow::from).collect(),
        }
    }

    /// Render the human-readable `summary.md`.
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("# Harness rig run: {}\n\n", self.run.label));
        out.push_str(&format!("- Model: `{}`\n", self.run.model));
        out.push_str(&format!(
            "- Endpoint host: `{}` ({})\n",
            self.run.base_url_host, self.run.api_style
        ));
        out.push_str(&format!("- Date: {}\n", self.run.date));
        out.push_str(&format!("- Rig commit: `{}`\n", self.run.rig_commit));
        out.push_str(&format!("- Task-set hash: `{}`\n", self.run.task_set_hash));
        out.push_str(&format!(
            "- Limits: {} tool calls per turn, {}s per task\n\n",
            self.run.max_steps, self.run.timeout_secs
        ));
        let total = |name: &str| self.totals.get(name).copied().unwrap_or(0);
        out.push_str(&format!(
            "**{} passed, {} failed, {} error, {} skipped** of {} tasks.\n\n",
            total("passed"),
            total("failed"),
            total("error"),
            total("skipped"),
            self.tasks.len()
        ));
        if !self.failure_classes.is_empty() {
            let classes: Vec<String> = self
                .failure_classes
                .iter()
                .map(|(class, count)| format!("{class}: {count}"))
                .collect();
            out.push_str(&format!("Failure classes: {}.\n\n", classes.join(", ")));
        }
        out.push_str(
            "| Task | Category | Status | Class | Checks | Turns | Tool calls (denied) | Shim | Tokens | Time (s) | Note |\n",
        );
        out.push_str("|---|---|---|---|---|---|---|---|---|---|---|\n");
        for row in &self.tasks {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {}/{} | {} | {} ({}) | {} | {} | {:.1} | {} |\n",
                row.id,
                row.category,
                row.status.as_str(),
                row.failure_class.map_or("", FailureClass::as_str),
                row.checks_passed,
                row.checks_total,
                row.turns,
                row.tool_calls,
                row.tool_calls_denied,
                row.shim_recovered_tool_calls,
                row.tokens,
                row.wall_time_ms as f64 / 1000.0,
                row.reason
                    .as_deref()
                    .map(|reason| one_line(reason, 80))
                    .unwrap_or_default(),
            ));
        }
        out
    }
}

fn one_line(text: &str, limit: usize) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c == '\n' || c == '|' { ' ' } else { c })
        .collect();
    if flat.chars().count() > limit {
        let mut cut: String = flat.chars().take(limit).collect();
        cut.push('…');
        cut
    } else {
        flat
    }
}

/// Write `value` as pretty JSON.
pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| format!("cannot serialise {}: {error}", path.display()))?;
    std::fs::write(path, text + "\n")
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Read `summary.json` from a run directory.
pub fn read_summary(run_dir: &Path) -> Result<Summary, String> {
    let path = run_dir.join("summary.json");
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("cannot parse {}: {error}", path.display()))
}

fn delta(a: i64, b: i64) -> String {
    match b - a {
        0 => format!("{b}"),
        change => format!("{a} -> {b} ({change:+})"),
    }
}

/// Render the per-task difference between two runs as text.
///
/// Reports status changes, turns, tool calls and tokens for every task that
/// appears in either run.
pub fn compare(a: &Summary, b: &Summary) -> String {
    let rows_a: BTreeMap<&str, &SummaryRow> =
        a.tasks.iter().map(|row| (row.id.as_str(), row)).collect();
    let rows_b: BTreeMap<&str, &SummaryRow> =
        b.tasks.iter().map(|row| (row.id.as_str(), row)).collect();
    let mut ids: Vec<&str> = rows_a.keys().chain(rows_b.keys()).copied().collect();
    ids.sort_unstable();
    ids.dedup();

    let mut out = String::new();
    out.push_str(&format!(
        "A: {} ({} @ {}, {})\n",
        a.run.label, a.run.model, a.run.base_url_host, a.run.date
    ));
    out.push_str(&format!(
        "B: {} ({} @ {}, {})\n",
        b.run.label, b.run.model, b.run.base_url_host, b.run.date
    ));
    if a.run.task_set_hash != b.run.task_set_hash {
        out.push_str("WARNING: the two runs used different task sets (task-set hash differs).\n");
    }
    out.push('\n');
    out.push_str(&format!(
        "{:<28} {:<20} {:<16} {:<16} {}\n",
        "task", "status", "turns", "tool calls", "tokens"
    ));
    let mut changed = 0usize;
    for id in ids {
        match (rows_a.get(id), rows_b.get(id)) {
            (Some(row_a), Some(row_b)) => {
                let status = if row_a.status == row_b.status {
                    row_b.status.as_str().to_string()
                } else {
                    changed += 1;
                    format!("{} -> {}", row_a.status.as_str(), row_b.status.as_str())
                };
                out.push_str(&format!(
                    "{:<28} {:<20} {:<16} {:<16} {}\n",
                    id,
                    status,
                    delta(i64::from(row_a.turns), i64::from(row_b.turns)),
                    delta(row_a.tool_calls as i64, row_b.tool_calls as i64),
                    delta(i64::from(row_a.tokens), i64::from(row_b.tokens)),
                ));
            }
            (Some(row_a), None) => {
                changed += 1;
                out.push_str(&format!(
                    "{:<28} {} -> (not in B)\n",
                    id,
                    row_a.status.as_str()
                ));
            }
            (None, Some(row_b)) => {
                changed += 1;
                out.push_str(&format!(
                    "{:<28} (not in A) -> {}\n",
                    id,
                    row_b.status.as_str()
                ));
            }
            (None, None) => {}
        }
    }
    let total = |summary: &Summary, name: &str| summary.totals.get(name).copied().unwrap_or(0);
    out.push_str(&format!(
        "\nA: {} passed, {} failed, {} error, {} skipped\n",
        total(a, "passed"),
        total(a, "failed"),
        total(a, "error"),
        total(a, "skipped")
    ));
    out.push_str(&format!(
        "B: {} passed, {} failed, {} error, {} skipped\n",
        total(b, "passed"),
        total(b, "failed"),
        total(b, "error"),
        total(b, "skipped")
    ));
    out.push_str(&format!("{changed} task(s) changed status.\n"));
    out
}
