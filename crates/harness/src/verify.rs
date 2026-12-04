//! Verifying the done-contract, independently of whoever did the work.
//!
//! [`Verifier`] is the hook the Verify phase calls. [`IndependentVerifier`]
//! is the implementation the orchestrator uses:
//!
//! - It starts a **separate agent** through the kernel
//!   ([`KernelPort::spawn_verifier`]): a fresh conversation, the read-only
//!   profile, locked down by the syscall gate, its own budget, optionally its
//!   own provider. It is never given the worker's conversation or summary.
//! - **Deterministic checks are run by this code**, not by a model, through
//!   gated read-only tool calls made as the verifier agent. What a file says
//!   cannot change their outcome.
//! - **Commands** (`command_succeeds`, `tests_pass`) are not read-only. They
//!   run only when the operator allows it, the done-contract was part of the
//!   approved plan, and the kernel grants the verifier that plan's commands;
//!   then on a private copy of the workspace, without network. Otherwise the
//!   check is `not_verified`, with the reason — never passed.
//! - **Statements** (`state_assertion`) are judged by the verifier agent,
//!   which must cite evidence. This code checks every citation against the
//!   signed receipt of the verifier's own turn; a verdict without valid
//!   evidence is downgraded to `not_verified`.
//! - **Manual checks** are listed for the user and never passed.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::config::HarnessConfig;
use crate::docs::{Brief, Check, CheckKind, CheckStatus, DoneContract, Plan, SessionDoc};
use crate::port::{
    AgentId, KernelPort, PortError, ToolEvent, ToolOutcome, TurnOutcome, VerifierSpec,
};
use crate::prompts;
use crate::state::{CheckResult, EvidenceKind, EvidenceRef};
use crate::structured::parse_reply;
use crate::wait::RateLimitWaiter;

/// Read-only tools offered to the verifier's model (those the registry
/// classifies read-only; the gate enforces it either way).
pub const VERIFIER_TOOLS: [&str; 8] = [
    "read_file",
    "list_directory",
    "stat_path",
    "grep",
    "glob",
    "search_files",
    "git_status",
    "git_diff",
];

/// What a verifier is given. It deliberately has no field for the worker's
/// conversation, summaries or findings.
pub struct VerifyRequest<'a> {
    /// The kernel.
    pub port: &'a Arc<dyn KernelPort>,
    /// The orchestrating agent whose work is verified.
    pub parent: AgentId,
    /// Orchestrator configuration (the verifier's provider, model, budget).
    pub config: &'a HarnessConfig,
    /// Waits out rate limits.
    pub waiter: &'a RateLimitWaiter,
    /// The user's request as typed.
    pub request: &'a str,
    /// The brief.
    pub brief: Option<&'a Brief>,
    /// The plan (only step titles are shown to the verifier's model).
    pub plan: Option<&'a Plan>,
    /// The done-contract to check.
    pub done: &'a DoneContract,
    /// Files reported as changed.
    pub files_changed: &'a [String],
    /// Where that list came from (`receipts` or `findings`).
    pub files_source: &'a str,
    /// Whether the contract was part of a plan approval that is still in
    /// force. Commands are never run without it.
    pub commands_approved: bool,
    /// Called once with the verifier agent when it has been started.
    pub on_started: &'a (dyn Fn(AgentId) + Send + Sync),
}

/// The verifier agent that ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierInfo {
    /// The agent.
    pub agent: AgentId,
    /// The provider that served its turns, when it took one.
    pub provider: Option<String>,
    /// The model that served its turns, when it took one.
    pub model: Option<String>,
    /// Receipt ids of its turns.
    pub receipt_ids: Vec<String>,
    /// Provider tokens it used.
    pub tokens: u32,
}

/// What one verification produced.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerificationRun {
    /// One result per check, in the contract's order.
    pub results: Vec<CheckResult>,
    /// The verifier agent, when one was started.
    pub verifier: Option<VerifierInfo>,
    /// Tool calls of the verifier that the kernel refused, as `tool: reason`.
    pub denied_tools: Vec<String>,
}

/// Judges the done-contract.
#[async_trait::async_trait]
pub trait Verifier: Send + Sync {
    /// One result per check, in the contract's order. A check that could not
    /// be judged must come back as [`CheckStatus::NotVerified`] with the
    /// reason, never as passed. The orchestrator additionally never accepts
    /// `Passed` for a manual check.
    async fn verify(&self, request: &VerifyRequest<'_>) -> VerificationRun;
}

/// The independent verifier agent (see the module documentation).
#[derive(Debug, Clone, Copy, Default)]
pub struct IndependentVerifier;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawEvidence {
    Object {
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        call_id: Option<String>,
    },
    Text(String),
}

#[derive(Debug, Deserialize)]
struct RawVerdict {
    #[serde(default)]
    id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    evidence: Vec<RawEvidence>,
}

#[derive(Debug, Deserialize)]
struct VerifyReply {
    #[serde(default)]
    verdicts: Vec<RawVerdict>,
}

/// A tool call the verifier really made, according to its signed receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Observed {
    call_id: String,
    path: Option<String>,
    result_digest: String,
}

fn result(check: &Check, status: CheckStatus, evidence: impl Into<String>) -> CheckResult {
    CheckResult {
        id: check.id.clone(),
        description: check.description.clone(),
        status,
        evidence: evidence.into(),
        kind: check.kind,
        manual: check.manual,
        refs: Vec::new(),
    }
}

fn normal_path(path: &str) -> &str {
    let path = path.trim();
    path.strip_prefix("./").unwrap_or(path)
}

fn tail(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.trim().to_string();
    }
    let kept: String = text.chars().skip(count - max_chars).collect();
    format!("…{}", kept.trim())
}

fn not_found(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("not found")
        || error.contains("notfound")
        || error.contains("no such file")
        || error.contains("does not exist")
}

/// What a `file_unchanged` check compares: the digest of `path` as `agent`
/// reads it through the gate, or [`ABSENT_BASELINE`](crate::docs::ABSENT_BASELINE)
/// when it does not exist. `Err` carries why it could not be established.
pub(crate) async fn file_fingerprint(
    port: &dyn KernelPort,
    agent: AgentId,
    path: &str,
) -> Result<String, String> {
    let (exists, _) = IndependentVerifier::exists(port, agent, path).await?;
    if !exists {
        return Ok(crate::docs::ABSENT_BASELINE.to_string());
    }
    match port
        .call_tool(agent, "read_file", serde_json::json!({"path": path}))
        .await
    {
        Ok(ToolOutcome::Success(data)) => data
            .get("content")
            .and_then(|content| content.as_str())
            .map(|content| crate::digest(content.as_bytes()))
            .ok_or_else(|| format!("{path} was read but returned no text")),
        Ok(ToolOutcome::Failed(error)) => Err(format!("{path} could not be read: {error}")),
        Ok(ToolOutcome::Denied(reason)) => {
            Err(format!("read_file was refused by the kernel: {reason}"))
        }
        Err(error) => Err(format!("read_file could not be called: {error}")),
    }
}

impl IndependentVerifier {
    /// Whether `path` exists, read through the gate as the verifier.
    /// `Err` carries why it could not be established.
    async fn exists(
        port: &dyn KernelPort,
        verifier: AgentId,
        path: &str,
    ) -> Result<(bool, String), String> {
        match port
            .call_tool(verifier, "stat_path", serde_json::json!({"path": path}))
            .await
        {
            Ok(ToolOutcome::Success(data)) => {
                let exists = data.get("exists").and_then(|exists| exists.as_bool()) != Some(false);
                Ok((exists, crate::digest(data.to_string().as_bytes())))
            }
            Ok(ToolOutcome::Failed(error)) if not_found(&error) => {
                Ok((false, crate::digest(error.as_bytes())))
            }
            Ok(ToolOutcome::Failed(error)) => {
                Err(format!("{path} could not be inspected: {error}"))
            }
            Ok(ToolOutcome::Denied(reason)) => {
                Err(format!("stat_path was refused by the kernel: {reason}"))
            }
            Err(error) => Err(format!("stat_path could not be called: {error}")),
        }
    }

    async fn file_check(port: &dyn KernelPort, verifier: AgentId, check: &Check) -> CheckResult {
        let path = check.path.clone().unwrap_or_default();
        let (exists, digest) = match Self::exists(port, verifier, &path).await {
            Ok(found) => found,
            Err(reason) => return result(check, CheckStatus::NotVerified, reason),
        };
        let file_ref = |digest: String| EvidenceRef {
            kind: EvidenceKind::File,
            reference: path.clone(),
            digest: Some(digest),
        };
        match check.kind {
            CheckKind::FileExists => {
                let mut outcome = if exists {
                    result(check, CheckStatus::Passed, format!("{path} exists"))
                } else {
                    result(check, CheckStatus::Failed, format!("{path} does not exist"))
                };
                outcome.refs.push(file_ref(digest));
                outcome
            }
            CheckKind::FileUnchanged => {
                let Some(baseline) = check.baseline.as_deref() else {
                    return result(
                        check,
                        CheckStatus::NotVerified,
                        format!("no baseline of {path} was recorded before the work started"),
                    );
                };
                let now = match file_fingerprint(port, verifier, &path).await {
                    Ok(now) => now,
                    Err(reason) => return result(check, CheckStatus::NotVerified, reason),
                };
                let absent = crate::docs::ABSENT_BASELINE;
                let mut outcome = match (baseline == absent, now == absent, baseline == now) {
                    (true, true, _) => result(
                        check,
                        CheckStatus::Passed,
                        format!("{path} still does not exist"),
                    ),
                    (_, _, true) => result(
                        check,
                        CheckStatus::Passed,
                        format!("{path} is unchanged ({now})"),
                    ),
                    (true, false, _) => {
                        result(check, CheckStatus::Failed, format!("{path} was created"))
                    }
                    (false, true, _) => {
                        result(check, CheckStatus::Failed, format!("{path} was removed"))
                    }
                    (false, false, false) => result(
                        check,
                        CheckStatus::Failed,
                        format!("{path} changed ({baseline} before, {now} now)"),
                    ),
                };
                outcome.refs.push(file_ref(now));
                outcome
            }
            CheckKind::FileAbsent => {
                let mut outcome = if exists {
                    result(check, CheckStatus::Failed, format!("{path} exists"))
                } else {
                    result(check, CheckStatus::Passed, format!("{path} does not exist"))
                };
                outcome.refs.push(file_ref(digest));
                outcome
            }
            _ => {
                if !exists {
                    let mut outcome =
                        result(check, CheckStatus::Failed, format!("{path} does not exist"));
                    outcome.refs.push(file_ref(digest));
                    return outcome;
                }
                let content = match port
                    .call_tool(verifier, "read_file", serde_json::json!({"path": path}))
                    .await
                {
                    Ok(ToolOutcome::Success(data)) => data
                        .get("content")
                        .and_then(|content| content.as_str())
                        .map(str::to_string),
                    Ok(ToolOutcome::Failed(error)) => {
                        return result(
                            check,
                            CheckStatus::NotVerified,
                            format!("{path} could not be read: {error}"),
                        )
                    }
                    Ok(ToolOutcome::Denied(reason)) => {
                        return result(
                            check,
                            CheckStatus::NotVerified,
                            format!("read_file was refused by the kernel: {reason}"),
                        )
                    }
                    Err(error) => {
                        return result(
                            check,
                            CheckStatus::NotVerified,
                            format!("read_file could not be called: {error}"),
                        )
                    }
                };
                let Some(content) = content else {
                    return result(
                        check,
                        CheckStatus::NotVerified,
                        format!("{path} was read but returned no text"),
                    );
                };
                let pattern = check.pattern.clone().unwrap_or_default();
                let found = if check.regex {
                    match regex::RegexBuilder::new(&pattern)
                        .size_limit(1 << 20)
                        .build()
                    {
                        Ok(expression) => expression.is_match(&content),
                        Err(error) => {
                            return result(
                                check,
                                CheckStatus::NotVerified,
                                format!("the pattern is not a usable regular expression: {error}"),
                            )
                        }
                    }
                } else {
                    content.contains(&pattern)
                };
                let what = if check.regex { "pattern" } else { "text" };
                let mut outcome = if found {
                    result(
                        check,
                        CheckStatus::Passed,
                        format!("{path} contains the {what}"),
                    )
                } else {
                    result(
                        check,
                        CheckStatus::Failed,
                        format!("{path} does not contain the {what}"),
                    )
                };
                outcome
                    .refs
                    .push(file_ref(crate::digest(content.as_bytes())));
                outcome
            }
        }
    }

    async fn command_check(
        request: &VerifyRequest<'_>,
        verifier: AgentId,
        granted: &Result<(), String>,
        check: &Check,
    ) -> CheckResult {
        let not_run = |why: String| result(check, CheckStatus::NotVerified, why);
        if !request.config.verifier.allow_commands {
            return not_run(
                "the command was not run: the verifier is not allowed to run commands ([orchestrator.verifier] allow_commands is off)"
                    .into(),
            );
        }
        if !request.commands_approved {
            return not_run(
                "the command was not run: the done-contract is not part of a plan approval that is in force"
                    .into(),
            );
        }
        if let Err(reason) = granted {
            return not_run(format!(
                "the command was not run: the kernel did not grant it: {reason}"
            ));
        }
        let command = check.command.clone().unwrap_or_default();
        let arguments = serde_json::json!({"command": command, "args": check.args});
        let line = std::iter::once(command.as_str())
            .chain(check.args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        // The gate wants an exact, single-use approval of this very call.
        if let Err(error) = request.port.approve_command(verifier, &arguments) {
            return not_run(format!("the command could not be approved: {error}"));
        }
        match request
            .port
            .call_tool(verifier, "run_command", arguments)
            .await
        {
            Ok(ToolOutcome::Success(data)) => {
                let reference = EvidenceRef {
                    kind: EvidenceKind::Command,
                    reference: line.clone(),
                    digest: Some(crate::digest(data.to_string().as_bytes())),
                };
                let mut outcome = match data.get("exit_code").and_then(|code| code.as_i64()) {
                    Some(0) => result(
                        check,
                        CheckStatus::Passed,
                        format!("`{line}` exited with code 0"),
                    ),
                    Some(code) => {
                        let output = ["stderr", "stdout"]
                            .iter()
                            .filter_map(|stream| data.get(stream).and_then(|text| text.as_str()))
                            .find(|text| !text.trim().is_empty())
                            .map(|text| format!(": {}", tail(text, 300)))
                            .unwrap_or_default();
                        result(
                            check,
                            CheckStatus::Failed,
                            format!("`{line}` exited with code {code}{output}"),
                        )
                    }
                    None => not_run(format!("`{line}` reported no exit code")),
                };
                outcome.refs.push(reference);
                outcome
            }
            Ok(ToolOutcome::Failed(error)) => not_run(format!(
                "the command could not be run (no usable command backend): {error}"
            )),
            Ok(ToolOutcome::Denied(reason)) => {
                not_run(format!("the command was refused by the kernel: {reason}"))
            }
            Err(error) => not_run(format!("the command could not be run: {error}")),
        }
    }

    /// The page the verifier's model gets. Built only from the request, the
    /// brief, the contract, plan titles and the changed-files list.
    fn prompt(request: &VerifyRequest<'_>, judged: &[&Check]) -> String {
        let brief = request.brief.map(SessionDoc::body).unwrap_or_default();
        let plan: String = match request.plan {
            Some(plan) if !plan.steps.is_empty() => plan
                .steps
                .iter()
                .enumerate()
                .map(|(index, step)| format!("{}. {}\n", index + 1, step.title))
                .collect(),
            _ => "_none_\n".to_string(),
        };
        let files: String = if request.files_changed.is_empty() {
            "_none reported_\n".to_string()
        } else {
            request
                .files_changed
                .iter()
                .map(|path| format!("- {path}\n"))
                .collect()
        };
        // The contract as it was written: earlier verdicts are not shown.
        let mut contract = request.done.clone();
        for check in &mut contract.checks {
            check.status = CheckStatus::Pending;
            check.evidence = None;
        }
        let assertions: String = judged
            .iter()
            .map(|check| {
                format!(
                    "- {}: {}\n  How to check: {}\n",
                    check.id, check.description, check.verify
                )
            })
            .collect();
        prompts::fill(
            prompts::VERIFY,
            &[
                ("request", request.request),
                ("brief", &brief),
                ("plan", &plan),
                ("files_source", request.files_source),
                ("files", &files),
                ("done", &contract.body()),
                ("assertions", &assertions),
            ],
        )
    }

    async fn turn(
        request: &VerifyRequest<'_>,
        verifier: AgentId,
        message: &str,
    ) -> Result<TurnOutcome, PortError> {
        let wall_time = request.config.verifier.budget.wall_time;
        let call = request
            .waiter
            .retry(|| request.port.turn(verifier, message));
        if wall_time.is_zero() {
            return call.await;
        }
        let grace = (wall_time / 4).min(Duration::from_secs(30));
        match tokio::time::timeout(wall_time + grace, call).await {
            Ok(outcome) => outcome,
            Err(_) => Err(PortError::new(format!(
                "the verifier did not finish within {} seconds",
                wall_time.as_secs_f32()
            ))),
        }
    }

    /// The tool calls the verifier's signed receipts say it made and the
    /// gate admitted, each with the path it read (when the receipt's argument
    /// digest matches the call the orchestrator saw).
    fn observed(
        request: &VerifyRequest<'_>,
        verifier: AgentId,
        turns: &[TurnOutcome],
        info: &mut VerifierInfo,
    ) -> Result<Vec<Observed>, String> {
        let mut observed = Vec::new();
        for turn in turns {
            let receipt = request
                .port
                .turn_receipt(verifier, &turn.request_id)
                .map_err(|error| format!("the verifier's receipt could not be read: {error}"))?
                .ok_or_else(|| "the verifier's turn has no receipt".to_string())?;
            info.provider = Some(receipt.provider_id.clone());
            info.model = Some(receipt.model_id.clone());
            info.receipt_ids.push(receipt.receipt_id.clone());
            for call in receipt.tool_calls.iter().filter(|call| call.allowed) {
                let event: Option<&ToolEvent> = turn.tool_events.iter().find(|event| {
                    event.call_id == call.call_id
                        && crate::digest(event.arguments.as_bytes()) == call.arguments_digest
                });
                let path = event
                    .and_then(|event| {
                        serde_json::from_str::<serde_json::Value>(&event.arguments).ok()
                    })
                    .and_then(|arguments| {
                        ["path", "directory"].iter().find_map(|key| {
                            arguments
                                .get(key)
                                .and_then(|path| path.as_str())
                                .map(|path| normal_path(path).to_string())
                        })
                    });
                observed.push(Observed {
                    call_id: call.call_id.clone(),
                    path,
                    result_digest: call.result_digest.clone(),
                });
            }
        }
        Ok(observed)
    }

    /// Check a model verdict's citations against what the verifier really
    /// did. `Err` says why the verdict cannot stand.
    fn validate(
        verdict: &RawVerdict,
        observed: &Result<Vec<Observed>, String>,
    ) -> Result<Vec<EvidenceRef>, String> {
        let observed = observed.as_ref().map_err(Clone::clone)?;
        let mut refs: Vec<EvidenceRef> = Vec::new();
        let mut push = |call: &Observed| {
            if !refs.iter().any(|known| known.reference == call.call_id) {
                refs.push(EvidenceRef {
                    kind: EvidenceKind::ToolCall,
                    reference: call.call_id.clone(),
                    digest: Some(call.result_digest.clone()),
                });
            }
        };
        let by_call = |id: &str| observed.iter().find(|call| call.call_id == id.trim());
        let by_path = |path: &str| {
            observed
                .iter()
                .find(|call| call.path.as_deref() == Some(normal_path(path)))
        };
        for cited in &verdict.evidence {
            match cited {
                RawEvidence::Object { path, call_id } => {
                    if path.is_none() && call_id.is_none() {
                        return Err("an evidence entry names neither a path nor a call".into());
                    }
                    if let Some(call_id) = call_id {
                        push(by_call(call_id).ok_or_else(|| {
                            format!(
                                "it cites tool call {call_id:?}, which the verifier did not make"
                            )
                        })?);
                    }
                    if let Some(path) = path {
                        push(by_path(path).ok_or_else(|| {
                            format!("it cites {path:?}, which the verifier did not read")
                        })?);
                    }
                }
                RawEvidence::Text(text) => {
                    push(by_call(text).or_else(|| by_path(text)).ok_or_else(|| {
                        format!(
                            "it cites {text:?}, which is neither a tool call the verifier made nor a path it read"
                        )
                    })?);
                }
            }
        }
        if refs.is_empty() {
            return Err("it cites no evidence".into());
        }
        Ok(refs)
    }

    /// Have the verifier agent judge the statements and validate what it
    /// says. Returns results keyed by check id.
    async fn judge(
        request: &VerifyRequest<'_>,
        verifier: AgentId,
        judged: &[&Check],
        info: &mut VerifierInfo,
        denied: &mut Vec<String>,
    ) -> Vec<CheckResult> {
        let budget = request.config.verifier.budget;
        let all = |reason: String| -> Vec<CheckResult> {
            judged
                .iter()
                .map(|check| result(check, CheckStatus::NotVerified, reason.clone()))
                .collect()
        };
        let mut turns = Vec::new();
        let first = match Self::turn(request, verifier, &Self::prompt(request, judged)).await {
            Ok(outcome) => outcome,
            Err(error) => return all(format!("the verifier's turn failed: {error}")),
        };
        let mut reply = parse_reply::<VerifyReply>(&first.content);
        turns.push(first);
        if let Err(error) = &reply {
            let repair = prompts::repair(&error.to_string(), true);
            if let Ok(outcome) = Self::turn(request, verifier, &repair).await {
                reply = parse_reply::<VerifyReply>(&outcome.content);
                turns.push(outcome);
            }
        }
        let mut out_of_steps = false;
        for turn in &turns {
            info.tokens = info.tokens.saturating_add(turn.tokens);
            out_of_steps |= turn.llm_requests > budget.max_steps;
            for event in &turn.tool_events {
                if let Some(reason) = &event.denial {
                    denied.push(format!("{}: {reason}", event.name));
                }
            }
        }
        let observed = Self::observed(request, verifier, &turns, info);
        if info.tokens > budget.max_tokens {
            return all(format!(
                "the verifier used {} tokens, more than its budget of {}; its verdicts are not used",
                info.tokens, budget.max_tokens
            ));
        }
        if out_of_steps {
            return all(format!(
                "the verifier ran out of its step budget ({} model rounds); its verdicts are not used",
                budget.max_steps
            ));
        }
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => return all(format!("the verifier's reply could not be read: {error}")),
        };
        judged
            .iter()
            .map(|check| {
                let Some(verdict) = reply
                    .verdicts
                    .iter()
                    .find(|verdict| verdict.id.trim() == check.id)
                else {
                    return result(
                        check,
                        CheckStatus::NotVerified,
                        "the verifier gave no verdict for this check",
                    );
                };
                let reason = verdict.reason.trim();
                let claimed = match verdict.status.trim().to_ascii_lowercase().as_str() {
                    "passed" => CheckStatus::Passed,
                    "failed" => CheckStatus::Failed,
                    _ => CheckStatus::NotVerified,
                };
                match (claimed, Self::validate(verdict, &observed)) {
                    (CheckStatus::NotVerified, validated) => {
                        let mut outcome = result(
                            check,
                            CheckStatus::NotVerified,
                            if reason.is_empty() {
                                "the verifier could not establish it"
                            } else {
                                reason
                            },
                        );
                        outcome.refs = validated.unwrap_or_default();
                        outcome
                    }
                    (status, Ok(refs)) => {
                        let mut outcome = result(check, status, reason);
                        outcome.refs = refs;
                        outcome
                    }
                    (status, Err(why)) => result(
                        check,
                        CheckStatus::NotVerified,
                        format!(
                            "the verifier answered {} but {why}, so the verdict is not used. It said: {reason}",
                            if status == CheckStatus::Passed {
                                "passed"
                            } else {
                                "failed"
                            }
                        ),
                    ),
                }
            })
            .collect()
    }
}

#[async_trait::async_trait]
impl Verifier for IndependentVerifier {
    async fn verify(&self, request: &VerifyRequest<'_>) -> VerificationRun {
        let checks = &request.done.checks;
        if checks.is_empty() {
            return VerificationRun::default();
        }
        let port = request.port.as_ref();
        let config = &request.config.verifier;
        let spec = VerifierSpec {
            name: format!(
                "verifier-{}",
                &uuid::Uuid::new_v4().simple().to_string()[..8]
            ),
            provider: config.provider.clone(),
            model: config.model.clone(),
            max_steps: config.budget.max_steps,
            max_tool_calls: config.budget.max_tool_calls,
            turn_deadline: config.budget.wall_time,
            tools: VERIFIER_TOOLS
                .iter()
                .filter(|name| port.tool_is_read_only(name) == Some(true))
                .map(|name| name.to_string())
                .collect(),
        };
        let verifier = match port.spawn_verifier(request.parent, spec).await {
            Ok(verifier) => verifier,
            Err(error) => {
                // Without an independent agent nothing is checked: checking
                // as the worker would not be a verification.
                return VerificationRun {
                    results: checks
                        .iter()
                        .map(|check| {
                            result(
                                check,
                                CheckStatus::NotVerified,
                                if check.manual {
                                    "manual check: for you to judge".to_string()
                                } else {
                                    format!("the verifier could not be started: {error}")
                                },
                            )
                        })
                        .collect(),
                    ..VerificationRun::default()
                };
            }
        };
        (request.on_started)(verifier);
        let mut info = VerifierInfo {
            agent: verifier,
            provider: None,
            model: None,
            receipt_ids: Vec::new(),
            tokens: 0,
        };
        let mut denied = Vec::new();
        let wants_commands = checks
            .iter()
            .any(|check| !check.manual && check.runs_command() && check.is_runnable());
        let granted: Result<(), String> =
            if wants_commands && config.allow_commands && request.commands_approved {
                port.grant_verification_commands(request.parent, verifier)
                    .map_err(|error| error.to_string())
            } else {
                Ok(())
            };

        let mut results: Vec<Option<CheckResult>> = Vec::with_capacity(checks.len());
        for check in checks {
            results.push(if check.manual {
                Some(result(
                    check,
                    CheckStatus::NotVerified,
                    "manual check: for you to judge",
                ))
            } else if check.is_judged() {
                None
            } else if !check.is_runnable() {
                Some(result(
                    check,
                    CheckStatus::NotVerified,
                    "the check does not say what to run",
                ))
            } else if check.runs_command() {
                Some(Self::command_check(request, verifier, &granted, check).await)
            } else {
                Some(Self::file_check(port, verifier, check).await)
            });
        }
        let judged: Vec<&Check> = checks.iter().filter(|check| check.is_judged()).collect();
        if !judged.is_empty() {
            let verdicts = Self::judge(request, verifier, &judged, &mut info, &mut denied).await;
            for verdict in verdicts {
                if let Some(index) = checks.iter().position(|check| check.id == verdict.id) {
                    results[index] = Some(verdict);
                }
            }
        }
        port.retire(verifier).await;
        VerificationRun {
            results: checks
                .iter()
                .zip(results)
                .map(|(check, outcome)| {
                    outcome.unwrap_or_else(|| {
                        result(
                            check,
                            CheckStatus::NotVerified,
                            "the verifier returned no result for this check",
                        )
                    })
                })
                .collect(),
            verifier: Some(info),
            denied_tools: denied,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed() -> Result<Vec<Observed>, String> {
        Ok(vec![
            Observed {
                call_id: "call_1".into(),
                path: Some("notes.txt".into()),
                result_digest: "sha256:aa".into(),
            },
            Observed {
                call_id: "call_2".into(),
                path: None,
                result_digest: "sha256:bb".into(),
            },
        ])
    }

    fn verdict(evidence: serde_json::Value) -> RawVerdict {
        serde_json::from_value(serde_json::json!({
            "id": "c1", "status": "passed", "reason": "seen", "evidence": evidence
        }))
        .unwrap()
    }

    #[test]
    fn evidence_must_name_calls_the_verifier_made() {
        let refs = IndependentVerifier::validate(
            &verdict(serde_json::json!([{"path": "./notes.txt"}, {"call_id": "call_2"}, "call_1"])),
            &observed(),
        )
        .unwrap();
        assert_eq!(refs.len(), 2, "the path and call_1 are the same call");
        assert!(refs.iter().all(
            |reference| reference.kind == EvidenceKind::ToolCall && reference.digest.is_some()
        ));

        for (cited, why) in [
            (serde_json::json!([]), "cites no evidence"),
            (serde_json::json!([{"call_id": "call_9"}]), "did not make"),
            (serde_json::json!([{"path": "other.txt"}]), "did not read"),
            (
                serde_json::json!([{"path": "notes.txt"}, {"call_id": "invented"}]),
                "did not make",
            ),
            (serde_json::json!(["trust me"]), "neither a tool call"),
            (serde_json::json!([{}]), "neither a path nor a call"),
        ] {
            let error = IndependentVerifier::validate(&verdict(cited), &observed()).unwrap_err();
            assert!(error.contains(why), "{error}");
        }
        // No receipt, no validation, no verdict.
        assert_eq!(
            IndependentVerifier::validate(
                &verdict(serde_json::json!([{"path": "notes.txt"}])),
                &Err("the verifier's turn has no receipt".into())
            ),
            Err("the verifier's turn has no receipt".into())
        );
    }
}
