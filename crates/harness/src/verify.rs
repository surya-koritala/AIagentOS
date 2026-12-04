//! Verifying the done-contract.
//!
//! [`Verifier`] is the hook the Verify phase calls. The built-in
//! implementation runs the runnable checks through gated tool calls as the
//! main agent and reports everything else as not verified. An independent
//! verifier agent can replace it by implementing the trait.

use crate::docs::{Brief, Check, CheckKind, CheckStatus, DoneContract, Findings, Plan};
use crate::port::{AgentId, KernelPort, ToolOutcome};
use crate::state::CheckResult;

/// What a verifier is given.
pub struct VerifyContext<'a> {
    /// The kernel.
    pub port: &'a dyn KernelPort,
    /// The agent whose access the checks run with.
    pub agent: AgentId,
    /// The brief, if one was written.
    pub brief: Option<&'a Brief>,
    /// The plan, if one was written.
    pub plan: Option<&'a Plan>,
    /// The findings so far.
    pub findings: &'a Findings,
}

/// Judges the done-contract.
#[async_trait::async_trait]
pub trait Verifier: Send + Sync {
    /// One result per check, in the contract's order. A check that could not
    /// be judged must come back as [`CheckStatus::NotVerified`] with the
    /// reason, never as passed.
    async fn verify(&self, context: &VerifyContext<'_>, done: &DoneContract) -> Vec<CheckResult>;
}

/// Runs the runnable checks through the syscall gate; marks the rest "not
/// verified".
#[derive(Debug, Clone, Copy, Default)]
pub struct BuiltinVerifier;

impl BuiltinVerifier {
    async fn run(context: &VerifyContext<'_>, check: &Check) -> (CheckStatus, String) {
        if !check.is_runnable() {
            let reason = if check.kind == CheckKind::StateAssertion || check.manual {
                "manual check: needs a reviewer"
            } else {
                "the check does not say what to run"
            };
            return (CheckStatus::NotVerified, reason.to_string());
        }
        let text = |value: &Option<String>| value.clone().unwrap_or_default();
        let (tool, arguments) = match check.kind {
            CheckKind::CommandSucceeds | CheckKind::TestsPass => (
                "run_command",
                serde_json::json!({"command": text(&check.command), "args": check.args}),
            ),
            CheckKind::FileExists => ("stat_path", serde_json::json!({"path": text(&check.path)})),
            CheckKind::FileContains => {
                ("read_file", serde_json::json!({"path": text(&check.path)}))
            }
            CheckKind::StateAssertion => {
                return (
                    CheckStatus::NotVerified,
                    "manual check: needs a reviewer".to_string(),
                )
            }
        };
        let outcome = match context.port.call_tool(context.agent, tool, arguments).await {
            Ok(outcome) => outcome,
            Err(error) => {
                return (
                    CheckStatus::NotVerified,
                    format!("{tool} could not be called: {error}"),
                )
            }
        };
        match (check.kind, outcome) {
            (_, ToolOutcome::Denied(reason)) => (
                CheckStatus::NotVerified,
                format!("{tool} was refused by the kernel: {reason}"),
            ),
            (CheckKind::CommandSucceeds | CheckKind::TestsPass, ToolOutcome::Success(data)) => {
                match data.get("exit_code").and_then(|code| code.as_i64()) {
                    Some(0) => (CheckStatus::Passed, "exit code 0".to_string()),
                    Some(code) => (CheckStatus::Failed, format!("exit code {code}")),
                    None => (
                        CheckStatus::NotVerified,
                        "the command reported no exit code".to_string(),
                    ),
                }
            }
            (CheckKind::CommandSucceeds | CheckKind::TestsPass, ToolOutcome::Failed(error)) => (
                CheckStatus::NotVerified,
                format!("the command could not be run: {error}"),
            ),
            (CheckKind::FileExists, ToolOutcome::Success(data)) => {
                if data.get("exists").and_then(|exists| exists.as_bool()) == Some(false) {
                    (CheckStatus::Failed, "the file does not exist".to_string())
                } else {
                    (CheckStatus::Passed, "the file exists".to_string())
                }
            }
            (CheckKind::FileContains, ToolOutcome::Success(data)) => {
                let content = data
                    .get("content")
                    .and_then(|content| content.as_str())
                    .unwrap_or_default();
                if content.contains(text(&check.pattern).as_str()) {
                    (CheckStatus::Passed, "the text is present".to_string())
                } else {
                    (
                        CheckStatus::Failed,
                        "the text is not in the file".to_string(),
                    )
                }
            }
            (CheckKind::FileExists | CheckKind::FileContains, ToolOutcome::Failed(error)) => (
                CheckStatus::Failed,
                format!("the file could not be read: {error}"),
            ),
            (CheckKind::StateAssertion, _) => (
                CheckStatus::NotVerified,
                "manual check: needs a reviewer".to_string(),
            ),
        }
    }
}

#[async_trait::async_trait]
impl Verifier for BuiltinVerifier {
    async fn verify(&self, context: &VerifyContext<'_>, done: &DoneContract) -> Vec<CheckResult> {
        let mut results = Vec::with_capacity(done.checks.len());
        for check in &done.checks {
            let (status, evidence) = Self::run(context, check).await;
            results.push(CheckResult {
                id: check.id.clone(),
                description: check.description.clone(),
                status,
                evidence,
            });
        }
        results
    }
}
