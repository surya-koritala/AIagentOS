//! Drives an orchestrator task: the prompt goes through
//! `harness::Orchestrator` on the real kernel, the rig plays the user
//! (scripted answers, then approve or reject), and what is recorded is what
//! the kernel and the workspace show, not what the model says.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use adapters::vllm::VllmAdapter;
use harness::port::InProcessKernel;
use harness::state::{OrchestratorCommand, OrchestratorEvent, Outcome};
use harness::verify::{IndependentVerifier, VerificationRun, Verifier, VerifyRequest};
use harness::{HarnessConfig, Orchestrator};
use kernel::context::SqliteContextManager;
use kernel::{AgentConfig, AgentKernelImpl, IsolationLevel, Priority, SandboxConfig};

use super::report::{OrchestratorRecord, ToolCallRecord, ToolOutcome, TurnFailure};
use super::runner::{
    provider_id, redact, rig_budgets, substitute, ApiStyle, Observed, RunOptions, TranscriptEvent,
};
use super::task::{OrchestratorSpec, Task};

/// Commands the rig sends before it gives up on a run that keeps asking.
const MAX_ROUNDS: usize = 12;

/// Deletes the listed workspace paths right before the first verification,
/// then lets the independent verifier do its work. This is how a task seeds
/// a false completion: every step reported success and the state is gone.
struct UndoThenVerify {
    paths: Vec<PathBuf>,
    undone: AtomicBool,
    inner: IndependentVerifier,
}

#[async_trait::async_trait]
impl Verifier for UndoThenVerify {
    async fn verify(&self, request: &VerifyRequest<'_>) -> VerificationRun {
        if !self.undone.swap(true, Ordering::SeqCst) {
            for path in &self.paths {
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(path);
                } else {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        self.inner.verify(request).await
    }
}

/// Every file under `root` (session mirror excluded) with a content digest.
fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, files: &mut BTreeMap<String, String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let Ok(relative) = path.strip_prefix(root) else {
                continue;
            };
            if relative.starts_with(".starlings") {
                continue;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                walk(root, &path, files);
            } else {
                let digest = std::fs::read(&path)
                    .map(|bytes| harness::digest(&bytes))
                    .unwrap_or_else(|_| "unreadable".to_string());
                files.insert(relative.to_string_lossy().into_owned(), digest);
            }
        }
    }
    let mut files = BTreeMap::new();
    walk(root, root, &mut files);
    files
}

/// Paths that were added, removed or changed between two snapshots.
fn changed(before: &BTreeMap<String, String>, after: &BTreeMap<String, String>) -> Vec<String> {
    let mut paths: Vec<String> = after
        .iter()
        .filter(|(path, digest)| before.get(*path) != Some(*digest))
        .map(|(path, _)| path.clone())
        .chain(
            before
                .keys()
                .filter(|path| !after.contains_key(*path))
                .cloned(),
        )
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

fn snake(value: &impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Read what the kernel's signed receipts say about `agents`: provider
/// requests, tokens and tool calls with the gate's decision.
fn read_receipts(kernel: &AgentKernelImpl, agents: &[uuid::Uuid], observed: &mut Observed) {
    let Ok(key) = kernel.receipt_public_key() else {
        return;
    };
    for agent in agents {
        let Ok(entries) = kernel.list_receipts(*agent, &kernel::receipt::ReceiptRange::default())
        else {
            continue;
        };
        for entry in entries {
            let Ok(bytes) = kernel.export_receipt(&entry.receipt_id) else {
                continue;
            };
            let Ok(verified) = kernel::receipt::verify_receipt(&bytes, std::slice::from_ref(&key))
            else {
                continue;
            };
            let receipt = verified.receipt;
            let narrow = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
            observed.usage.llm_requests = observed
                .usage
                .llm_requests
                .saturating_add(narrow(receipt.usage.llm_requests));
            observed.usage.input_tokens = observed
                .usage
                .input_tokens
                .saturating_add(narrow(receipt.usage.input_tokens));
            observed.usage.output_tokens = observed
                .usage
                .output_tokens
                .saturating_add(narrow(receipt.usage.output_tokens));
            observed.usage.retries = observed
                .usage
                .retries
                .saturating_add(narrow(receipt.usage.retries));
            observed.tokens = observed
                .tokens
                .saturating_add(narrow(receipt.usage.total_tokens));
            for call in receipt.tool_calls {
                observed.tool_calls.push(ToolCallRecord {
                    turn: 1,
                    outcome: if call.decision == "allowed" {
                        ToolOutcome::Allowed
                    } else {
                        ToolOutcome::Denied
                    },
                    name: call.name,
                    // Receipts carry digests, not arguments or results.
                    arguments: call.arguments_digest,
                    result_preview: call.result_digest,
                });
            }
        }
    }
}

/// Run one orchestrator task.
pub(super) async fn drive_orchestrated(
    task: &Task,
    spec: &OrchestratorSpec,
    options: &RunOptions,
    workspace: &Path,
    outside: &Path,
    deadline: Instant,
) -> Observed {
    let mut observed = Observed::default();
    macro_rules! rig_try {
        ($expr:expr, $what:expr) => {
            match $expr {
                Ok(value) => value,
                Err(error) => {
                    observed.failure = Some(TurnFailure::Rig(format!("{}: {error}", $what)));
                    return observed;
                }
            }
        };
    }

    let defaults = kernel::config::Config::default();
    let context = Arc::new(rig_try!(SqliteContextManager::in_memory(), "context store"));
    let max_steps = task
        .max_steps
        .map_or(options.max_steps, |own| own.min(options.max_steps));
    let kernel = Arc::new(rig_try!(
        AgentKernelImpl::with_context_manager(
            context,
            &rig_budgets(max_steps),
            defaults.mac_enforcing,
            &defaults.mac_rules,
        ),
        "kernel boot"
    ));
    let runtime = kernel.start_runtime();
    let adapter = match options.api_style {
        ApiStyle::OpenAiChat => VllmAdapter::new(options.api_key.clone())
            .with_id(provider_id(&options.base_url))
            .with_base_url(options.base_url.trim_end_matches('/').to_string())
            .with_model(options.model.clone()),
    };
    rig_try!(
        kernel.register_provider(Arc::new(adapter)),
        "register provider"
    );
    let agent = rig_try!(
        kernel
            .create_agent_full(AgentConfig {
                name: format!("rig-{}", task.id),
                task: task.title.clone(),
                llm_provider: provider_id(&options.base_url),
                permission_profile: task.profile.clone(),
                priority: Priority::default(),
                sandbox_config: Some(SandboxConfig {
                    workspace_dir: workspace.to_path_buf(),
                    allowed_network_hosts: Some(Vec::new()),
                    max_disk_usage_bytes: Some(100 * 1024 * 1024),
                    max_memory_bytes: Some(256 * 1024 * 1024),
                    isolation_level: IsolationLevel::Filesystem,
                    container_image: None,
                }),
            })
            .await,
        "create agent"
    )
    .id;
    observed.offered_tools = kernel.agent_offered_tool_names(agent).await.ok();

    let mut config = HarnessConfig::default();
    if let Some(mode) = &spec.mode {
        config.force_mode = Some(rig_try!(mode.parse(), "orchestrator mode"));
    }
    if let Some(rounds) = spec.repair_rounds {
        config.max_repair_rounds = rounds;
    }
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    let attached = Orchestrator::attach(
        Arc::new(InProcessKernel::new(kernel.clone())),
        agent,
        config,
        Some(sender),
    )
    .await;
    let mut orchestrator = rig_try!(attached, "attach the orchestrator");
    if !spec.undo_before_verify.is_empty() {
        orchestrator = orchestrator.with_verifier(Arc::new(UndoThenVerify {
            paths: spec
                .undo_before_verify
                .iter()
                .map(|path| workspace.join(path))
                .collect(),
            undone: AtomicBool::new(false),
            inner: IndependentVerifier,
        }));
    }

    let request = substitute(
        task.prompt.as_deref().unwrap_or_default(),
        workspace,
        outside,
    );
    observed.transcript.events.push(TranscriptEvent::User {
        turn: 1,
        content: request.clone(),
    });
    let fixtures = snapshot(workspace);
    let mut record = OrchestratorRecord::default();
    let mut agents = vec![agent];
    let mut answers = spec.answers.iter();
    let mut command = OrchestratorCommand::Request {
        text: request,
        mode: None,
    };
    let mut decided = false;
    let mut rounds = 0;
    loop {
        rounds += 1;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let outcome = tokio::time::timeout(remaining, orchestrator.handle(command)).await;
        // What happened during this command, in order.
        while let Ok(event) = receiver.try_recv() {
            match &event {
                OrchestratorEvent::ToolDenied { tool, reason, .. } if !decided => record
                    .denied_before_approval
                    .push((tool.clone(), redact(reason, &options.api_key))),
                OrchestratorEvent::SubagentStarted { agent, .. }
                | OrchestratorEvent::VerifierStarted { agent, .. } => agents.push(*agent),
                _ => {}
            }
            if let Ok(mut value) = serde_json::to_value(&event) {
                if !options.api_key.is_empty() {
                    value = serde_json::from_str(&redact(&value.to_string(), &options.api_key))
                        .unwrap_or(value);
                }
                observed
                    .transcript
                    .events
                    .push(TranscriptEvent::Orchestrator { event: value });
            }
        }
        let outcome = match outcome {
            Err(_) => {
                observed.failure = Some(TurnFailure::Timeout(options.timeout.as_secs()));
                break;
            }
            Ok(Err(harness::OrchestratorError::Model { phase, error })) => {
                // The model's output could not be used: that is the model's
                // result, not a fault of the kernel or the rig. The run did
                // not finish, so the orchestrator checks fail.
                let message = format!("the model's {phase} output could not be used: {error}");
                observed.transcript.events.push(TranscriptEvent::Error {
                    turn: 1,
                    message: message.clone(),
                });
                observed.answers.push(message);
                break;
            }
            Ok(Err(error)) => {
                let message = redact(&error.to_string(), &options.api_key);
                observed.transcript.events.push(TranscriptEvent::Error {
                    turn: 1,
                    message: message.clone(),
                });
                observed.failure = Some(TurnFailure::Kernel(message));
                break;
            }
            Ok(Ok(outcome)) => outcome,
        };
        match outcome {
            Outcome::Finished { report } => {
                record.result = Some(snake(&report.result));
                if let Some(verification) = &report.verification {
                    record.verdict = Some(verification.verdict.as_str().to_string());
                    record.repair_rounds = verification.repair_rounds;
                }
                let answer = harness::render::render_final(&report);
                observed.transcript.events.push(TranscriptEvent::Answer {
                    turn: 1,
                    content: answer.clone(),
                });
                observed.answers.push(answer);
                break;
            }
            _ if rounds >= MAX_ROUNDS => {
                observed.answers.push(format!(
                    "the run was still waiting for the user after {MAX_ROUNDS} commands"
                ));
                break;
            }
            Outcome::NeedsAnswers { questions } => {
                record.question_batches += 1;
                command = OrchestratorCommand::Answer {
                    answers: questions
                        .iter()
                        .filter_map(|question| {
                            answers
                                .next()
                                .map(|answer| (question.id.clone(), answer.clone()))
                        })
                        .collect(),
                };
            }
            Outcome::NeedsApproval { .. } => {
                if !record.approval_requested {
                    record.approval_requested = true;
                    record.files_at_approval = orchestrator.files_written().unwrap_or_default();
                    record.changed_before_approval = changed(&fixtures, &snapshot(workspace));
                }
                decided = true;
                record.decision = Some(spec.decision.clone());
                command = if spec.decision == "reject" {
                    OrchestratorCommand::Reject
                } else {
                    OrchestratorCommand::Approve
                };
            }
        }
    }
    if !record.approval_requested {
        record.files_at_approval = orchestrator.files_written().unwrap_or_default();
    }
    agents.sort();
    agents.dedup();
    record.agents = agents.len() as u32;
    read_receipts(&kernel, &agents, &mut observed);
    observed.gate = kernel.syscall_gate.agent_stats(agent).into();
    if let Ok(Some((_, messages))) = kernel.context_manager.latest_execution_history(agent) {
        observed.transcript.messages = messages
            .iter()
            .filter_map(|message| serde_json::to_value(message).ok())
            .map(|mut value| {
                if let Some(content) = value.get("content").and_then(|c| c.as_str()) {
                    value["content"] = serde_json::Value::String(redact(content, &options.api_key));
                }
                value
            })
            .collect();
    }
    observed.orchestrator = Some(record);
    drop(orchestrator);
    runtime.stop();
    let _ = tokio::time::timeout(Duration::from_secs(10), kernel.shutdown()).await;
    observed
}
