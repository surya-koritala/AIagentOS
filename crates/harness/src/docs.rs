//! The session workspace documents: typed structs with a readable markdown
//! form.
//!
//! Every document renders to markdown a person can open and read, followed by
//! one fenced JSON block that is the machine-readable form. Parsing reads the
//! block; rendering is deterministic, so `parse(render(doc)) == doc`.

use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// The fixed set of documents in a session workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionFile {
    /// `brief.md` — the understood task, assumptions and open questions.
    Brief,
    /// `done.md` — the done-contract: checks that can be run.
    Done,
    /// `plan.md` — ordered steps.
    Plan,
    /// `findings.md` — what research and execution found.
    Findings,
    /// `decisions.md` — decisions and the user's answers.
    Decisions,
    /// `log.md` — chronological events.
    Log,
}

impl SessionFile {
    /// Every document, in display order.
    pub const ALL: [SessionFile; 6] = [
        SessionFile::Brief,
        SessionFile::Done,
        SessionFile::Plan,
        SessionFile::Findings,
        SessionFile::Decisions,
        SessionFile::Log,
    ];

    /// The file name, for example `brief.md`.
    pub fn file_name(self) -> &'static str {
        match self {
            SessionFile::Brief => "brief.md",
            SessionFile::Done => "done.md",
            SessionFile::Plan => "plan.md",
            SessionFile::Findings => "findings.md",
            SessionFile::Decisions => "decisions.md",
            SessionFile::Log => "log.md",
        }
    }
}

/// A typed session document.
pub trait SessionDoc: Serialize + DeserializeOwned {
    /// Which file this document is.
    const FILE: SessionFile;
    /// The human-readable part of the markdown (without the data block).
    fn body(&self) -> String;
}

const DATA_MARKER: &str =
    "<!-- starlings:data (machine-readable form of this document; tools read this block) -->";

/// Why a document's markdown could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DocError {
    /// The markdown has no data block.
    #[error("the document has no machine-readable data block")]
    MissingData,
    /// The data block is not valid for this document type.
    #[error("the document's data block is invalid: {0}")]
    InvalidData(String),
}

/// Render a document to markdown: readable body, then the data block.
pub fn render<T: SessionDoc>(doc: &T) -> String {
    let data = serde_json::to_string_pretty(doc).unwrap_or_else(|_| "{}".to_string());
    format!(
        "{}\n\n{DATA_MARKER}\n```json\n{data}\n```\n",
        doc.body().trim_end()
    )
}

/// Parse a document from its markdown.
pub fn parse<T: SessionDoc>(markdown: &str) -> Result<T, DocError> {
    let start = markdown.rfind(DATA_MARKER).ok_or(DocError::MissingData)?;
    let rest = &markdown[start + DATA_MARKER.len()..];
    let open = rest.find("```json").ok_or(DocError::MissingData)?;
    let rest = &rest[open + "```json".len()..];
    let close = rest.find("\n```").ok_or(DocError::MissingData)?;
    serde_json::from_str(rest[..close].trim())
        .map_err(|error| DocError::InvalidData(error.to_string()))
}

fn bullets(items: &[String], empty: &str) -> String {
    if items.is_empty() {
        return format!("_{empty}_\n");
    }
    items.iter().map(|item| format!("- {item}\n")).collect()
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ─── brief.md ────────────────────────────────────────────────────────────────

/// How an open question stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuestionStatus {
    /// Not answered yet.
    Open,
    /// Answered from files or memory, without asking the user.
    Resolved,
    /// Answered by the user.
    Answered,
    /// Not asked; the brief proceeds on an assumption.
    Assumed,
}

/// A question the brief could not settle from the request alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenQuestion {
    /// Stable id within the brief.
    pub id: String,
    /// The question.
    pub question: String,
    /// Whether the answer would change the plan. Only these are put to the
    /// user.
    pub changes_plan: bool,
    /// Suggested answers.
    #[serde(default)]
    pub choices: Vec<String>,
    /// Where the question stands.
    pub status: QuestionStatus,
    /// The answer or assumption, once there is one.
    #[serde(default)]
    pub answer: Option<String>,
    /// Where the answer came from (a file path, `memory`, `user`).
    #[serde(default)]
    pub source: Option<String>,
}

/// `brief.md`: what is really being asked.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Brief {
    /// The request as the user typed it.
    pub request: String,
    /// What is wanted.
    pub what: String,
    /// How it is to be done.
    pub how: String,
    /// Where (files, systems, scope).
    pub r#where: String,
    /// Which of the possible readings or options applies.
    pub which: String,
    /// Assumptions the plan rests on.
    #[serde(default)]
    pub assumptions: Vec<String>,
    /// Questions and how each was settled.
    #[serde(default)]
    pub open_questions: Vec<OpenQuestion>,
}

impl SessionDoc for Brief {
    const FILE: SessionFile = SessionFile::Brief;
    fn body(&self) -> String {
        let mut text = String::from("# Brief\n\n");
        text.push_str(&format!("**Request:** {}\n\n", one_line(&self.request)));
        for (title, value) in [
            ("What", &self.what),
            ("How", &self.how),
            ("Where", &self.r#where),
            ("Which", &self.which),
        ] {
            let value = if value.trim().is_empty() {
                "_not stated_"
            } else {
                value.trim()
            };
            text.push_str(&format!("## {title}\n\n{value}\n\n"));
        }
        text.push_str("## Assumptions\n\n");
        text.push_str(&bullets(&self.assumptions, "none"));
        text.push_str("\n## Open questions\n\n");
        if self.open_questions.is_empty() {
            text.push_str("_none_\n");
        }
        for question in &self.open_questions {
            let status = match question.status {
                QuestionStatus::Open => "open",
                QuestionStatus::Resolved => "resolved without asking",
                QuestionStatus::Answered => "answered by the user",
                QuestionStatus::Assumed => "assumed",
            };
            text.push_str(&format!(
                "- **{}** ({}{}): {}\n",
                question.id,
                status,
                if question.changes_plan {
                    ", changes the plan"
                } else {
                    ""
                },
                one_line(&question.question)
            ));
            if let Some(answer) = &question.answer {
                text.push_str(&format!("  - Answer: {}", one_line(answer)));
                if let Some(source) = &question.source {
                    text.push_str(&format!(" (source: {source})"));
                }
                text.push('\n');
            }
        }
        text
    }
}

// ─── done.md ─────────────────────────────────────────────────────────────────

/// What kind of check a done-contract entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    /// A command exits successfully.
    CommandSucceeds,
    /// A file exists.
    FileExists,
    /// A file contains a text (a literal, or a regular expression when the
    /// check says so).
    FileContains,
    /// A file does not exist.
    FileAbsent,
    /// A file is the same as when the done-contract was written (or still
    /// absent if it was absent then). The orchestrator records the file's
    /// digest as the check's `baseline` before any step runs.
    FileUnchanged,
    /// A test command passes.
    TestsPass,
    /// A statement about the resulting state, for a verifier to judge.
    StateAssertion,
}

/// Where a check stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Not run yet.
    #[default]
    Pending,
    /// Run and passed.
    Passed,
    /// Run and failed.
    Failed,
    /// Could not be verified (manual, or the run was not possible).
    NotVerified,
}

/// One entry of the done-contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Stable id.
    pub id: String,
    /// What must be true.
    pub description: String,
    /// The kind of check.
    pub kind: CheckKind,
    /// How to verify it, in words.
    pub verify: String,
    /// True when a person (or a later verifier) must judge it; such a check is
    /// never run automatically.
    #[serde(default)]
    pub manual: bool,
    /// Command to run (`command_succeeds`, `tests_pass`).
    #[serde(default)]
    pub command: Option<String>,
    /// Command arguments.
    #[serde(default)]
    pub args: Vec<String>,
    /// File path (`file_exists`, `file_contains`).
    #[serde(default)]
    pub path: Option<String>,
    /// Text the file must contain (`file_contains`).
    #[serde(default)]
    pub pattern: Option<String>,
    /// Treat `pattern` as a regular expression instead of a literal.
    #[serde(default)]
    pub regex: bool,
    /// `file_unchanged`: the file's digest when the contract was written,
    /// or [`ABSENT_BASELINE`] if it did not exist. Recorded by the
    /// orchestrator, never by the model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
    /// Current status.
    #[serde(default)]
    pub status: CheckStatus,
    /// What the last verification observed.
    #[serde(default)]
    pub evidence: Option<String>,
}

impl Check {
    /// Whether the check carries everything needed to run it automatically.
    pub fn is_runnable(&self) -> bool {
        if self.manual {
            return false;
        }
        let present =
            |value: &Option<String>| value.as_deref().is_some_and(|v| !v.trim().is_empty());
        match self.kind {
            CheckKind::CommandSucceeds | CheckKind::TestsPass => present(&self.command),
            CheckKind::FileExists | CheckKind::FileAbsent | CheckKind::FileUnchanged => {
                present(&self.path)
            }
            CheckKind::FileContains => present(&self.path) && present(&self.pattern),
            CheckKind::StateAssertion => false,
        }
    }

    /// Whether the check is a statement for the verifier agent to judge on
    /// evidence (a `state_assertion` that is not left to a person).
    pub fn is_judged(&self) -> bool {
        self.kind == CheckKind::StateAssertion && !self.manual
    }

    /// Whether the check runs a command (which is not a read-only act).
    pub fn runs_command(&self) -> bool {
        matches!(self.kind, CheckKind::CommandSucceeds | CheckKind::TestsPass)
    }

    /// The kind as it is written in documents (`file_exists`, …).
    pub fn kind_name(&self) -> String {
        serde_json::to_value(self.kind)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_default()
    }
}

/// The `baseline` of a `file_unchanged` check whose file did not exist when
/// the contract was written.
pub const ABSENT_BASELINE: &str = "absent";

/// `done.md`: what "done" means, as checks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DoneContract {
    /// The checks.
    #[serde(default)]
    pub checks: Vec<Check>,
}

impl DoneContract {
    /// Digest of what the contract demands: every check's content, without
    /// its status or evidence. A plan records this digest and the plan's
    /// approval covers it, so the contract cannot be changed after approval
    /// without a new plan version.
    pub fn identity_digest(&self) -> String {
        #[derive(Serialize)]
        struct CheckIdentity<'a> {
            id: &'a str,
            description: &'a str,
            kind: CheckKind,
            verify: &'a str,
            manual: bool,
            command: &'a Option<String>,
            args: &'a [String],
            path: &'a Option<String>,
            pattern: &'a Option<String>,
            regex: bool,
        }
        let identity: Vec<CheckIdentity<'_>> = self
            .checks
            .iter()
            .map(|check| CheckIdentity {
                id: &check.id,
                description: &check.description,
                kind: check.kind,
                verify: &check.verify,
                manual: check.manual,
                command: &check.command,
                args: &check.args,
                path: &check.path,
                pattern: &check.pattern,
                regex: check.regex,
            })
            .collect();
        crate::digest(
            serde_json::to_string(&identity)
                .unwrap_or_default()
                .as_bytes(),
        )
    }
}

impl SessionDoc for DoneContract {
    const FILE: SessionFile = SessionFile::Done;
    fn body(&self) -> String {
        let mut text =
            String::from("# Done means\n\nThe task is done when every check below holds.\n\n");
        if self.checks.is_empty() {
            text.push_str("_no checks defined_\n");
        }
        for check in &self.checks {
            let mark = match check.status {
                CheckStatus::Passed => "[x]",
                CheckStatus::Failed => "[!]",
                CheckStatus::Pending | CheckStatus::NotVerified => "[ ]",
            };
            let kind = check.kind_name();
            text.push_str(&format!(
                "- {mark} **{}** ({kind}{}): {}\n  - Verify: {}\n",
                check.id,
                if check.manual { ", manual" } else { "" },
                one_line(&check.description),
                one_line(&check.verify),
            ));
            let status = match check.status {
                CheckStatus::Pending => "pending",
                CheckStatus::Passed => "passed",
                CheckStatus::Failed => "failed",
                CheckStatus::NotVerified => "not verified",
            };
            text.push_str(&format!("  - Status: {status}"));
            if let Some(evidence) = &check.evidence {
                text.push_str(&format!(" — {}", one_line(evidence)));
            }
            text.push('\n');
        }
        text
    }
}

// ─── plan.md ─────────────────────────────────────────────────────────────────

/// Whether a step only reads or also changes state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    /// Uses read-only tools only; runs without approval.
    ReadOnly,
    /// Changes state; waits for plan approval.
    Changing,
}

/// Where a step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    /// Not started.
    #[default]
    Pending,
    /// In progress.
    Running,
    /// Finished.
    Done,
    /// Failed (after any retry).
    Failed,
    /// Not run because something it depends on failed or the plan was
    /// rejected.
    Skipped,
}

/// One step of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    /// Stable id.
    pub id: String,
    /// Short title.
    pub title: String,
    /// What to do.
    #[serde(default)]
    pub detail: String,
    /// Read-only or changing.
    pub kind: StepKind,
    /// Role of the agent that carries it out.
    #[serde(default)]
    pub role: String,
    /// Tools the step expects to use.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Ids of steps that must finish first.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Current status.
    #[serde(default)]
    pub status: StepStatus,
    /// Exact calls needing a per-tool approval that the step intends to
    /// make. They are shown with the plan and covered by its approval
    /// digest: a user's approval of the plan answers exactly these calls,
    /// for the agent working this step, as many times as listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_calls: Vec<PlannedCall>,
}

/// One exact tool call a plan step lists for approval together with the
/// plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedCall {
    /// The tool, for example `run_command`.
    pub tool: String,
    /// The exact arguments, compared in canonical form (see
    /// [`canonical_arguments`]).
    pub arguments: serde_json::Value,
    /// How many calls the plan approval answers (at least 1).
    #[serde(default = "one_use")]
    pub uses: u32,
}

fn one_use() -> u32 {
    1
}

impl PlannedCall {
    /// The call as one line: `tool {"arguments":...} (xN)`.
    pub fn display(&self) -> String {
        let arguments =
            serde_json::to_string(&canonical_arguments(&self.arguments)).unwrap_or_default();
        if self.uses > 1 {
            format!("{} {arguments} (x{})", self.tool, self.uses)
        } else {
            format!("{} {arguments}", self.tool)
        }
    }

    /// Whether `tool` called with `arguments` is exactly this call.
    pub fn matches(&self, tool: &str, arguments: &serde_json::Value) -> bool {
        self.tool == tool && canonical_arguments(&self.arguments) == canonical_arguments(arguments)
    }
}

/// Tool arguments in the form plan-listed calls are compared in: object keys
/// sorted, and fields that are `null` or an empty list dropped (they mean
/// the same as an absent field). Every other value must be identical.
pub fn canonical_arguments(value: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map
                .iter()
                .filter(|(_, value)| {
                    !value.is_null() && !value.as_array().is_some_and(|items| items.is_empty())
                })
                .collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            Value::Object(
                entries
                    .into_iter()
                    .map(|(key, value)| (key.clone(), canonical_arguments(value)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_arguments).collect()),
        other => other.clone(),
    }
}

/// `plan.md`: the ordered steps.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Plan {
    /// Version of the plan within the session; approvals name it.
    pub plan_version: u64,
    /// One-paragraph statement of the approach.
    #[serde(default)]
    pub summary: String,
    /// The steps, in order.
    #[serde(default)]
    pub steps: Vec<PlanStep>,
    /// What will change if the plan is carried out.
    #[serde(default)]
    pub will_change: Vec<String>,
    /// What is deliberately out of scope.
    #[serde(default)]
    pub will_not_do: Vec<String>,
    /// Known risks.
    #[serde(default)]
    pub risks: Vec<String>,
    /// [`DoneContract::identity_digest`] of the contract this plan is meant
    /// to satisfy. Part of the approval digest.
    #[serde(default)]
    pub done_digest: Option<String>,
}

impl Plan {
    /// Digest of everything an approval covers: the version, the approach,
    /// every step's content and the stated changes. Step statuses are left
    /// out, so progress does not invalidate an approval; any other edit does.
    pub fn approval_digest(&self) -> String {
        #[derive(Serialize)]
        struct StepIdentity<'a> {
            id: &'a str,
            title: &'a str,
            detail: &'a str,
            kind: StepKind,
            role: &'a str,
            tools: &'a [String],
            depends_on: &'a [String],
            // Left out when empty, so plans without listed calls keep the
            // digest they had before calls could be listed.
            #[serde(skip_serializing_if = "Vec::is_empty")]
            approved_calls: Vec<PlannedCall>,
        }
        #[derive(Serialize)]
        struct PlanIdentity<'a> {
            plan_version: u64,
            summary: &'a str,
            steps: Vec<StepIdentity<'a>>,
            will_change: &'a [String],
            will_not_do: &'a [String],
            done_digest: &'a Option<String>,
        }
        let identity = PlanIdentity {
            plan_version: self.plan_version,
            summary: &self.summary,
            steps: self
                .steps
                .iter()
                .map(|step| StepIdentity {
                    id: &step.id,
                    title: &step.title,
                    detail: &step.detail,
                    kind: step.kind,
                    role: &step.role,
                    tools: &step.tools,
                    depends_on: &step.depends_on,
                    approved_calls: step
                        .approved_calls
                        .iter()
                        .map(|call| PlannedCall {
                            tool: call.tool.clone(),
                            arguments: canonical_arguments(&call.arguments),
                            uses: call.uses,
                        })
                        .collect(),
                })
                .collect(),
            will_change: &self.will_change,
            will_not_do: &self.will_not_do,
            done_digest: &self.done_digest,
        };
        crate::digest(
            serde_json::to_string(&identity)
                .unwrap_or_default()
                .as_bytes(),
        )
    }

    /// The step with this id.
    pub fn step(&self, id: &str) -> Option<&PlanStep> {
        self.steps.iter().find(|step| step.id == id)
    }

    /// Whether any step changes state.
    pub fn has_changing_steps(&self) -> bool {
        self.steps
            .iter()
            .any(|step| step.kind == StepKind::Changing)
    }

    /// Whether a step can run before approval: it is read-only and so is
    /// everything it (transitively) depends on.
    pub fn runs_before_approval(&self, id: &str) -> bool {
        fn visit(plan: &Plan, id: &str, depth: usize) -> bool {
            let Some(step) = plan.step(id) else {
                return false;
            };
            if step.kind != StepKind::ReadOnly || depth > plan.steps.len() {
                return false;
            }
            step.depends_on
                .iter()
                .all(|dependency| visit(plan, dependency, depth + 1))
        }
        visit(self, id, 0)
    }
}

impl SessionDoc for Plan {
    const FILE: SessionFile = SessionFile::Plan;
    fn body(&self) -> String {
        let mut text = format!("# Plan (version {})\n\n", self.plan_version);
        if !self.summary.trim().is_empty() {
            text.push_str(&format!("{}\n\n", self.summary.trim()));
        }
        text.push_str("## Steps\n\n");
        if self.steps.is_empty() {
            text.push_str("_no steps_\n");
        }
        for (index, step) in self.steps.iter().enumerate() {
            let status = match step.status {
                StepStatus::Pending => "pending",
                StepStatus::Running => "running",
                StepStatus::Done => "done",
                StepStatus::Failed => "failed",
                StepStatus::Skipped => "skipped",
            };
            let kind = match step.kind {
                StepKind::ReadOnly => "read-only",
                StepKind::Changing => "changing",
            };
            text.push_str(&format!(
                "{}. **{}** — {} [{kind}, {status}]\n",
                index + 1,
                step.id,
                one_line(&step.title)
            ));
            if !step.detail.trim().is_empty() {
                text.push_str(&format!("   - {}\n", one_line(&step.detail)));
            }
            if !step.role.is_empty() {
                text.push_str(&format!("   - Role: {}\n", step.role));
            }
            if !step.tools.is_empty() {
                text.push_str(&format!("   - Tools: {}\n", step.tools.join(", ")));
            }
            if !step.depends_on.is_empty() {
                text.push_str(&format!("   - After: {}\n", step.depends_on.join(", ")));
            }
            for call in &step.approved_calls {
                text.push_str(&format!(
                    "   - Approved with the plan: `{}`\n",
                    one_line(&call.display())
                ));
            }
        }
        text.push_str("\n## What will change\n\n");
        text.push_str(&bullets(&self.will_change, "nothing"));
        text.push_str("\n## What will not be done\n\n");
        text.push_str(&bullets(&self.will_not_do, "nothing stated"));
        text.push_str("\n## Risks\n\n");
        text.push_str(&bullets(&self.risks, "none identified"));
        text
    }
}

// ─── findings.md ─────────────────────────────────────────────────────────────

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// The plan step it came from.
    pub step_id: String,
    /// Who found it (an agent role or `orchestrator`).
    pub source: String,
    /// The finding.
    pub summary: String,
    /// References that support it (file paths, lines, tool outputs).
    #[serde(default)]
    pub evidence: Vec<String>,
    /// When it was recorded (RFC 3339).
    pub at: String,
}

/// `findings.md`: appended findings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Findings {
    /// The findings, oldest first.
    #[serde(default)]
    pub items: Vec<Finding>,
}

impl SessionDoc for Findings {
    const FILE: SessionFile = SessionFile::Findings;
    fn body(&self) -> String {
        let mut text = String::from("# Findings\n\n");
        if self.items.is_empty() {
            text.push_str("_none yet_\n");
        }
        for finding in &self.items {
            text.push_str(&format!(
                "- [{}] ({}) {}\n",
                finding.step_id,
                finding.source,
                one_line(&finding.summary)
            ));
            for evidence in &finding.evidence {
                text.push_str(&format!("  - evidence: {}\n", one_line(evidence)));
            }
        }
        text
    }
}

// ─── decisions.md ────────────────────────────────────────────────────────────

/// What kind of decision an entry records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// Which mode triage chose.
    Mode,
    /// The user answered a question.
    UserAnswer,
    /// A question was not asked and an assumption stands in for the answer.
    Assumption,
    /// The user approved a plan.
    Approval,
    /// The user asked for changes to a plan.
    ChangeRequest,
    /// The user rejected a plan.
    Rejection,
    /// The orchestrator answered a sub-agent's question.
    ParentAnswer,
    /// An independent verification of the done-contract ended.
    Verification,
    /// Failing checks were sent back to be repaired.
    Repair,
}

/// One decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// When (RFC 3339).
    pub at: String,
    /// The kind of decision.
    pub kind: DecisionKind,
    /// The question or subject.
    pub subject: String,
    /// The decision or answer.
    pub text: String,
}

/// `decisions.md`: decisions and user answers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Decisions {
    /// The decisions, oldest first.
    #[serde(default)]
    pub items: Vec<Decision>,
}

impl SessionDoc for Decisions {
    const FILE: SessionFile = SessionFile::Decisions;
    fn body(&self) -> String {
        let mut text = String::from("# Decisions\n\n");
        if self.items.is_empty() {
            text.push_str("_none yet_\n");
        }
        for decision in &self.items {
            let kind = serde_json::to_value(decision.kind)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_default();
            text.push_str(&format!(
                "- {} — {kind}: {} → {}\n",
                decision.at,
                one_line(&decision.subject),
                one_line(&decision.text)
            ));
        }
        text
    }
}

// ─── log.md ──────────────────────────────────────────────────────────────────

/// One log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// When (RFC 3339).
    pub at: String,
    /// Short event name.
    pub event: String,
    /// Detail.
    #[serde(default)]
    pub detail: String,
}

/// `log.md`: chronological events.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Log {
    /// The entries, oldest first.
    #[serde(default)]
    pub entries: Vec<LogEntry>,
}

impl SessionDoc for Log {
    const FILE: SessionFile = SessionFile::Log;
    fn body(&self) -> String {
        let mut text = String::from("# Log\n\n");
        if self.entries.is_empty() {
            text.push_str("_empty_\n");
        }
        for entry in &self.entries {
            text.push_str(&format!("- {} — {}", entry.at, entry.event));
            if !entry.detail.trim().is_empty() {
                text.push_str(&format!(": {}", one_line(&entry.detail)));
            }
            text.push('\n');
        }
        text
    }
}
