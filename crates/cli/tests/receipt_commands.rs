use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kernel::connector::{
    LlmProviderAdapter, LlmResponse, LlmSession, LlmUsage, ProviderCapabilities, ProviderType,
    StandardMessage, ToolDefinition,
};
use kernel::{AgentKernelImpl, ConnectorError, ProviderId};

struct CliTestAdapter {
    id: ProviderId,
    delayed_calls: Arc<AtomicUsize>,
    delayed_calls_per_provider: usize,
}

struct CliTestSession {
    id: ProviderId,
    delayed_calls: Arc<AtomicUsize>,
    delayed_calls_per_provider: usize,
}

impl CliTestSession {
    async fn response(&self) -> Result<LlmResponse, ConnectorError> {
        if self.delayed_calls.fetch_add(1, Ordering::SeqCst) < self.delayed_calls_per_provider {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        Ok(LlmResponse {
            provider_metadata: None,
            content: format!("response from {}", self.id),
            finish_reason: Some("stop".into()),
            tokens_used: 7,
            usage: LlmUsage::reported(4, 3, 0),
            tool_calls: Vec::new(),
        })
    }
}

#[async_trait]
impl LlmSession for CliTestSession {
    async fn send(&self, _messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError> {
        self.response().await
    }

    async fn send_with_tools(
        &self,
        _messages: Vec<StandardMessage>,
        _tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        self.response().await
    }

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }

    fn provider_id(&self) -> &ProviderId {
        &self.id
    }

    fn model_id(&self) -> &str {
        "cli-regression-model"
    }
}

#[async_trait]
impl LlmProviderAdapter for CliTestAdapter {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn name(&self) -> &str {
        &self.id
    }

    fn provider_type(&self) -> ProviderType {
        ProviderType::Local
    }

    async fn is_available(&self) -> bool {
        true
    }

    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
        Ok(Box::new(CliTestSession {
            id: self.id.clone(),
            delayed_calls: Arc::clone(&self.delayed_calls),
            delayed_calls_per_provider: self.delayed_calls_per_provider,
        }))
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            native_streaming: true,
            prompt_cancellation: true,
            ..ProviderCapabilities::default()
        }
    }

    fn translate_to_provider(&self, message: &StandardMessage) -> serde_json::Value {
        serde_json::json!({ "role": message.role, "content": message.content })
    }

    fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
        Some(StandardMessage::assistant(value["content"].as_str()?))
    }
}

fn starlingsctl(addr: &str, token: Option<&str>, arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_starlingsctl"));
    command.arg("--addr").arg(addr);
    if let Some(token) = token {
        command.arg("--token").arg(token);
    }
    command
        .args(arguments)
        .output()
        .expect("run starlingsctl command")
}

fn assert_success(output: &Output, command: &str) {
    assert!(
        output.status.success(),
        "{command} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn parse_json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid JSON output ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn offline_starlingsctl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_starlingsctl"))
        .args(arguments)
        .output()
        .expect("run offline starlingsctl command")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starlingsctl_receipt_round_trip_verifies_offline_and_detects_tampering() {
    let kernel = Arc::new(AgentKernelImpl::new().unwrap());
    kernel
        .register_provider(Arc::new(CliTestAdapter {
            id: "cli-receipt".into(),
            delayed_calls: Arc::new(AtomicUsize::new(0)),
            delayed_calls_per_provider: 0,
        }))
        .unwrap();
    let server = kernel::syscall_server::SyscallServer::bind(kernel.clone(), "127.0.0.1:0")
        .await
        .unwrap();
    let address = server.local_addr().unwrap().to_string();
    let task = tokio::spawn(server.serve());

    let created = starlingsctl(
        &address,
        None,
        &["create", "Receipt agent", "answer briefly", "cli-receipt"],
    );
    assert_success(&created, "create");
    let agent = parse_json(&created)["id"].as_str().unwrap().to_string();
    for prompt in ["first prompt", "second prompt"] {
        assert_success(
            &starlingsctl(&address, None, &["message", &agent, prompt]),
            "message",
        );
    }

    let listed = starlingsctl(&address, None, &["receipt", "list", &agent]);
    assert_success(&listed, "receipt list");
    let receipts = parse_json(&listed);
    let receipts = receipts.as_array().unwrap();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0]["sequence"], 1);
    assert_eq!(receipts[1]["sequence"], 2);
    assert_eq!(receipts[1]["stop_reason"], "final_answer");
    let receipt_id = receipts[1]["receipt_id"].as_str().unwrap().to_string();
    let limited = starlingsctl(&address, None, &["receipt", "list", &agent, "--limit", "1"]);
    assert_success(&limited, "receipt list --limit");
    assert_eq!(parse_json(&limited).as_array().unwrap().len(), 1);

    let shown = starlingsctl(&address, None, &["receipt", "show", &agent, &receipt_id]);
    assert_success(&shown, "receipt show");
    let summary = String::from_utf8_lossy(&shown.stdout).to_string();
    assert!(summary.contains(&receipt_id), "{summary}");
    assert!(
        summary.contains("cli-receipt/cli-regression-model"),
        "{summary}"
    );
    assert!(summary.contains("signature OK"), "{summary}");
    // Receipts carry digests and metadata, never the prompt or the answer.
    assert!(!summary.contains("second prompt"), "{summary}");

    let directory = tempfile::tempdir().unwrap();
    let receipt_file = directory.path().join("receipt.json");
    let key_file = directory.path().join("receipt-key.json");
    let receipt_path = receipt_file.to_str().unwrap();
    let key_path = key_file.to_str().unwrap();
    assert_success(
        &starlingsctl(
            &address,
            None,
            &["receipt", "export", &agent, &receipt_id, receipt_path],
        ),
        "receipt export",
    );
    assert_success(
        &starlingsctl(&address, None, &["receipt", "public-key", key_path]),
        "receipt public-key",
    );
    let exported = std::fs::read(&receipt_file).unwrap();
    assert!(!String::from_utf8_lossy(&exported).contains("second prompt"));

    // The server is gone for the offline half: verification needs only the
    // receipt file and the public key file.
    assert_success(&starlingsctl(&address, None, &["stop", &agent]), "stop");
    task.abort();
    let _ = task.await;

    let verified =
        offline_starlingsctl(&["receipt", "verify", receipt_path, "--public-key", key_path]);
    assert_success(&verified, "offline receipt verify");
    let verified_summary = String::from_utf8_lossy(&verified.stdout).to_string();
    assert!(verified_summary.contains(&receipt_id), "{verified_summary}");
    assert!(
        verified_summary.contains("signature OK"),
        "{verified_summary}"
    );
    let as_json = offline_starlingsctl(&[
        "receipt",
        "verify",
        receipt_path,
        "--public-key",
        key_path,
        "--json",
    ]);
    assert_success(&as_json, "offline receipt verify --json");
    assert_eq!(parse_json(&as_json)["receipt_id"], receipt_id.as_str());

    // Flip one byte inside the signed body.
    let mut tampered = exported.clone();
    let position = tampered
        .windows(12)
        .position(|window| window == b"final_answer")
        .expect("stop reason in receipt");
    tampered[position] = b'F';
    let tampered_file = directory.path().join("tampered.json");
    std::fs::write(&tampered_file, &tampered).unwrap();
    let rejected = offline_starlingsctl(&[
        "receipt",
        "verify",
        tampered_file.to_str().unwrap(),
        "--public-key",
        key_path,
    ]);
    assert!(!rejected.status.success(), "tampered receipt verified");
    assert!(rejected.stdout.is_empty(), "no summary for a bad receipt");
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("receipt verification FAILED"),
        "{}",
        String::from_utf8_lossy(&rejected.stderr)
    );

    // A different installation's key does not verify the receipt either.
    let other = AgentKernelImpl::new().unwrap();
    let other_key = directory.path().join("other-key.json");
    std::fs::write(&other_key, other.receipt_public_key().unwrap().to_json()).unwrap();
    let wrong_key = offline_starlingsctl(&[
        "receipt",
        "verify",
        receipt_path,
        "--public-key",
        other_key.to_str().unwrap(),
    ]);
    assert!(
        !wrong_key.status.success(),
        "foreign key verified a receipt"
    );
}
