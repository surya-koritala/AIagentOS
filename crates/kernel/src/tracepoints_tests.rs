//! Span-tree tests (compiled with the `otel` feature). Names are asserted
//! against the constants in `tracepoints::attr`, so a semantic-convention
//! bump is one edit.

use std::sync::Arc;

use opentelemetry::trace::{SpanId, Status};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};

use super::*;
use crate::receipt::tests::{agent_config, install_script, text, tool_call};
use crate::{AgentId, AgentKernelImpl};

fn in_memory(kernel: &AgentKernelImpl, capture_content: bool) -> InMemorySpanExporter {
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    kernel
        .turn_audit
        .set_tracepoints(Tracepoints::with_provider(provider, capture_content));
    exporter
}

fn attribute(span: &SpanData, key: &str) -> Option<String> {
    span.attributes
        .iter()
        .find(|pair| pair.key.as_str() == key)
        .map(|pair| pair.value.as_str().into_owned())
}

fn named<'a>(spans: &'a [SpanData], prefix: &str) -> Vec<&'a SpanData> {
    spans
        .iter()
        .filter(|span| span.name.starts_with(prefix))
        .collect()
}

async fn denied_tool_turn(kernel: &AgentKernelImpl) -> AgentId {
    let agent = kernel
        .create_agent_full(agent_config("tracer", "read-only"))
        .await
        .unwrap()
        .id;
    install_script(
        kernel,
        agent,
        vec![
            Ok(tool_call(
                "call-9",
                "write_file",
                serde_json::json!({"path": "/tmp/span-secret-path", "content": "SPAN-ARGUMENT"}),
            )),
            Ok(text("SPAN-COMPLETION")),
        ],
    );
    kernel
        .send_message(agent, "SPAN-PROMPT please")
        .await
        .unwrap();
    agent
}

#[tokio::test]
async fn multi_step_turn_produces_nested_genai_spans() {
    let kernel = AgentKernelImpl::new().unwrap();
    let exporter = in_memory(&kernel, false);
    let agent = denied_tool_turn(&kernel).await;
    let spans = exporter.get_finished_spans().unwrap();

    let roots = named(&spans, attr::OP_INVOKE_AGENT);
    assert_eq!(roots.len(), 1);
    let root = roots[0];
    assert_eq!(root.name, format!("{} tracer", attr::OP_INVOKE_AGENT));
    assert_eq!(root.parent_span_id, SpanId::INVALID);
    let root_id = root.span_context.span_id();
    let trace_id = root.span_context.trace_id();

    let receipt_id = kernel
        .list_receipts(agent, &crate::receipt::ReceiptRange::default())
        .unwrap()[0]
        .receipt_id
        .clone();
    for (key, expected) in [
        (
            attr::GEN_AI_OPERATION_NAME,
            attr::OP_INVOKE_AGENT.to_string(),
        ),
        (attr::GEN_AI_AGENT_ID, agent.to_string()),
        (attr::GEN_AI_AGENT_NAME, "tracer".to_string()),
        (attr::GEN_AI_PROVIDER_NAME, "scripted".to_string()),
        (attr::GEN_AI_USAGE_INPUT_TOKENS, "8".to_string()),
        (attr::GEN_AI_USAGE_OUTPUT_TOKENS, "3".to_string()),
        (attr::STARLINGS_BUDGET_STEPS, "2".to_string()),
        (attr::STARLINGS_BUDGET_TOOL_CALLS, "1".to_string()),
        (attr::STARLINGS_BUDGET_TOKENS, "11".to_string()),
        (attr::STARLINGS_BUDGET_COST_MICRO_USD, "0".to_string()),
        (attr::STARLINGS_STOP_REASON, "final_answer".to_string()),
        (attr::STARLINGS_RECEIPT_ID, receipt_id),
        (attr::STARLINGS_RECEIPT_STORED, "true".to_string()),
        (
            attr::STARLINGS_POLICY_VERSION,
            kernel.policy_version(agent).await,
        ),
    ] {
        assert_eq!(attribute(root, key), Some(expected), "{key}");
    }
    for key in [
        attr::GEN_AI_REQUEST_MODEL,
        attr::GEN_AI_RESPONSE_MODEL,
        attr::GEN_AI_CONVERSATION_ID,
        attr::STARLINGS_REQUEST_ID,
    ] {
        assert!(attribute(root, key).is_some(), "{key} missing");
    }
    assert_eq!(root.status, Status::Unset);

    let chats = named(&spans, attr::OP_CHAT);
    assert_eq!(chats.len(), 2, "one chat span per provider call");
    for chat in &chats {
        assert_eq!(chat.parent_span_id, root_id);
        assert_eq!(chat.span_context.trace_id(), trace_id);
        assert_eq!(
            attribute(chat, attr::GEN_AI_OPERATION_NAME).as_deref(),
            Some(attr::OP_CHAT)
        );
        assert!(attribute(chat, attr::GEN_AI_REQUEST_MODEL).is_some());
        assert!(attribute(chat, attr::GEN_AI_RESPONSE_MODEL).is_some());
        assert!(attribute(chat, attr::GEN_AI_USAGE_INPUT_TOKENS).is_some());
        assert!(attribute(chat, attr::GEN_AI_USAGE_OUTPUT_TOKENS).is_some());
    }

    let tools = named(&spans, attr::OP_EXECUTE_TOOL);
    assert_eq!(tools.len(), 1);
    let tool = tools[0];
    assert_eq!(tool.name, format!("{} write_file", attr::OP_EXECUTE_TOOL));
    assert_eq!(tool.parent_span_id, root_id);
    assert_eq!(
        attribute(tool, attr::GEN_AI_TOOL_NAME).as_deref(),
        Some("write_file")
    );
    assert_eq!(
        attribute(tool, attr::GEN_AI_TOOL_CALL_ID).as_deref(),
        Some("call-9")
    );
    // Spans end in execution order: chat, tool, chat, then the turn.
    let order: Vec<&str> = spans
        .iter()
        .map(|span| span.name.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        order,
        [
            attr::OP_CHAT,
            attr::OP_EXECUTE_TOOL,
            attr::OP_CHAT,
            attr::OP_INVOKE_AGENT
        ]
    );
}

#[tokio::test]
async fn denied_tool_call_sets_decision_attributes_and_error_status() {
    let kernel = AgentKernelImpl::new().unwrap();
    let exporter = in_memory(&kernel, false);
    denied_tool_turn(&kernel).await;
    let spans = exporter.get_finished_spans().unwrap();
    let tool = named(&spans, attr::OP_EXECUTE_TOOL)[0];
    assert_eq!(
        attribute(tool, attr::STARLINGS_GATE_DECISION).as_deref(),
        Some("denied")
    );
    assert!(attribute(tool, attr::STARLINGS_GATE_REASON)
        .unwrap()
        .contains("missing capability"));
    assert_eq!(
        attribute(tool, attr::STARLINGS_TOOL_REQUIRED_CAPABILITIES).as_deref(),
        Some("CAP_FILE_WRITE")
    );
    assert_eq!(attribute(tool, attr::ERROR_TYPE).as_deref(), Some("denied"));
    assert!(matches!(tool.status, Status::Error { .. }));
    assert_eq!(attribute(tool, attr::STARLINGS_TOOL_APPROVAL_USED), None);
}

#[tokio::test]
async fn content_is_absent_by_default_and_present_when_enabled() {
    let secrets = [
        "SPAN-PROMPT",
        "SPAN-ARGUMENT",
        "SPAN-COMPLETION",
        "span-secret-path",
    ];
    let content_keys = [
        attr::GEN_AI_INPUT_MESSAGES,
        attr::GEN_AI_OUTPUT_MESSAGES,
        attr::GEN_AI_TOOL_CALL_ARGUMENTS,
        attr::GEN_AI_TOOL_CALL_RESULT,
    ];

    let kernel = AgentKernelImpl::new().unwrap();
    let exporter = in_memory(&kernel, false);
    denied_tool_turn(&kernel).await;
    for span in exporter.get_finished_spans().unwrap() {
        for key in content_keys {
            assert_eq!(attribute(&span, key), None, "{key} on {}", span.name);
        }
        let rendered = format!("{:?} {:?} {:?}", span.name, span.attributes, span.status);
        for secret in secrets {
            assert!(!rendered.contains(secret), "{} leaked {secret}", span.name);
        }
    }

    let kernel = AgentKernelImpl::new().unwrap();
    let exporter = in_memory(&kernel, true);
    denied_tool_turn(&kernel).await;
    let spans = exporter.get_finished_spans().unwrap();
    let root = named(&spans, attr::OP_INVOKE_AGENT)[0];
    assert!(attribute(root, attr::GEN_AI_INPUT_MESSAGES)
        .unwrap()
        .contains("SPAN-PROMPT"));
    let tool = named(&spans, attr::OP_EXECUTE_TOOL)[0];
    assert!(attribute(tool, attr::GEN_AI_TOOL_CALL_ARGUMENTS)
        .unwrap()
        .contains("SPAN-ARGUMENT"));
    assert!(attribute(tool, attr::GEN_AI_TOOL_CALL_RESULT).is_some());
    let last_chat = named(&spans, attr::OP_CHAT)[1];
    assert_eq!(
        attribute(last_chat, attr::GEN_AI_OUTPUT_MESSAGES).as_deref(),
        Some("SPAN-COMPLETION")
    );
}

#[tokio::test]
async fn failed_turn_sets_error_status_on_chat_and_turn_spans() {
    let kernel = AgentKernelImpl::new().unwrap();
    let exporter = in_memory(&kernel, false);
    let agent = kernel
        .create_agent_full(agent_config("tracer", "standard"))
        .await
        .unwrap()
        .id;
    install_script(
        &kernel,
        agent,
        vec![Err(crate::ConnectorError::ProtocolError(
            "bad frame".into(),
        ))],
    );
    assert!(kernel.send_message(agent, "fail").await.is_err());
    let spans = exporter.get_finished_spans().unwrap();
    let chat = named(&spans, attr::OP_CHAT)[0];
    assert!(matches!(chat.status, Status::Error { .. }));
    assert!(attribute(chat, attr::ERROR_TYPE).is_some());
    let root = named(&spans, attr::OP_INVOKE_AGENT)[0];
    assert!(matches!(root.status, Status::Error { .. }));
    assert_eq!(
        attribute(root, attr::STARLINGS_STOP_REASON).as_deref(),
        Some("error")
    );
}

#[tokio::test]
async fn cloned_child_turn_is_a_child_of_the_running_parent_turn() {
    struct Hanging {
        id: crate::ProviderId,
        entered: Arc<tokio::sync::Notify>,
    }
    #[async_trait::async_trait]
    impl crate::connector::LlmSession for Hanging {
        async fn send(
            &self,
            _: Vec<crate::connector::StandardMessage>,
        ) -> Result<crate::connector::LlmResponse, crate::ConnectorError> {
            self.entered.notify_one();
            std::future::pending().await
        }
        async fn send_with_tools(
            &self,
            messages: Vec<crate::connector::StandardMessage>,
            _: &[crate::connector::ToolDefinition],
        ) -> Result<crate::connector::LlmResponse, crate::ConnectorError> {
            self.send(messages).await
        }
        fn provider_id(&self) -> &crate::ProviderId {
            &self.id
        }
    }

    let kernel = Arc::new(AgentKernelImpl::new().unwrap());
    let exporter = in_memory(&kernel, false);
    let parent = kernel
        .create_agent_full(agent_config("lead", "standard"))
        .await
        .unwrap()
        .id;
    let child = uuid::Uuid::new_v4();
    kernel
        .clone_agent(parent, child, "worker".into(), Vec::new())
        .await
        .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    kernel.executors.insert(
        parent,
        Arc::new(tokio::sync::Mutex::new(
            crate::execution::AgentExecutor::new(
                parent,
                Box::new(Hanging {
                    id: "scripted".into(),
                    entered: entered.clone(),
                }),
                kernel.resource_broker.clone(),
                kernel.tool_registry.clone(),
                kernel.context_manager.clone(),
                kernel.syscall_gate.clone(),
                "system".into(),
            ),
        )),
    );
    let parent_kernel = kernel.clone();
    let parent_turn =
        tokio::spawn(async move { parent_kernel.send_message(parent, "delegate").await });
    tokio::time::timeout(std::time::Duration::from_secs(5), entered.notified())
        .await
        .expect("parent turn did not start");

    install_script(&kernel, child, vec![Ok(text("child done"))]);
    kernel.send_message(child, "sub-task").await.unwrap();
    parent_turn.abort();
    let _ = parent_turn.await;

    let spans = exporter.get_finished_spans().unwrap();
    let parent_root = spans
        .iter()
        .find(|span| span.name == format!("{} lead", attr::OP_INVOKE_AGENT))
        .unwrap();
    let child_root = spans
        .iter()
        .find(|span| span.name == format!("{} worker", attr::OP_INVOKE_AGENT))
        .unwrap();
    assert_eq!(
        child_root.parent_span_id,
        parent_root.span_context.span_id()
    );
    assert_eq!(
        child_root.span_context.trace_id(),
        parent_root.span_context.trace_id()
    );
    assert_eq!(
        attribute(child_root, attr::STARLINGS_PARENT_AGENT_ID),
        Some(parent.to_string())
    );
    assert_eq!(
        attribute(child_root, attr::STARLINGS_PARENT_RECEIPT_ID),
        attribute(parent_root, attr::STARLINGS_RECEIPT_ID)
    );
    // The dropped parent turn still closed its span, marked as an error.
    assert_eq!(
        attribute(parent_root, attr::STARLINGS_STOP_REASON).as_deref(),
        Some("cancelled")
    );
}

fn resolved(endpoint: &str) -> ResolvedOtelConfig {
    ResolvedOtelConfig {
        traces_url: format!("{endpoint}/v1/traces"),
        headers: vec![("x-collector-token".into(), "abc".into())],
        service_name: "starlings-test".into(),
        capture_content: false,
        max_queue_size: 64,
        export_timeout: std::time::Duration::from_secs(2),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exporter_down_does_not_fail_the_turn() {
    // Nothing listens on this port: every export fails.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);

    let kernel = AgentKernelImpl::new().unwrap();
    kernel
        .turn_audit
        .set_tracepoints(Tracepoints::from_resolved(&resolved(&endpoint)));
    let agent = denied_tool_turn(&kernel).await;
    // The turn and its receipt are unaffected, and shutdown still returns.
    assert_eq!(
        kernel
            .list_receipts(agent, &crate::receipt::ReceiptRange::default())
            .unwrap()
            .len(),
        1
    );
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        kernel.turn_audit.shutdown(),
    )
    .await
    .expect("shutdown must not hang on a dead collector");
    // A second turn after the exporter stopped also succeeds.
    install_script(&kernel, agent, vec![Ok(text("again"))]);
    assert_eq!(
        kernel.send_message(agent, "again").await.unwrap().content,
        "again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn otlp_http_collector_receives_a_well_formed_export_request() {
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use prost::Message as _;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let collector = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/traces"))
        .and(header("content-type", "application/x-protobuf"))
        .and(header("x-collector-token", "abc"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&collector)
        .await;

    let kernel = AgentKernelImpl::new().unwrap();
    kernel
        .turn_audit
        .set_tracepoints(Tracepoints::from_resolved(&resolved(&collector.uri())));
    let agent = denied_tool_turn(&kernel).await;
    // Shutdown flushes the queue.
    kernel.turn_audit.shutdown().await;

    let requests = collector.received_requests().await.unwrap();
    assert!(!requests.is_empty(), "collector received no export");
    let mut names = Vec::new();
    for request in &requests {
        let export = ExportTraceServiceRequest::decode(request.body.as_slice())
            .expect("body is an OTLP ExportTraceServiceRequest");
        for resource_spans in export.resource_spans {
            let resource = resource_spans.resource.expect("resource");
            assert!(resource.attributes.iter().any(|pair| {
                pair.key == "service.name" && format!("{:?}", pair.value).contains("starlings-test")
            }));
            for scope_spans in resource_spans.scope_spans {
                let scope = scope_spans.scope.expect("scope");
                assert_eq!(scope.name, INSTRUMENTATION_SCOPE);
                assert_eq!(scope_spans.schema_url, GENAI_SEMCONV_SCHEMA_URL);
                for span in scope_spans.spans {
                    assert_eq!(span.trace_id.len(), 16);
                    assert_eq!(span.span_id.len(), 8);
                    assert!(span.end_time_unix_nano >= span.start_time_unix_nano);
                    if span.name.starts_with(attr::OP_INVOKE_AGENT) {
                        assert!(span.attributes.iter().any(|pair| {
                            pair.key == attr::GEN_AI_AGENT_ID
                                && format!("{:?}", pair.value).contains(&agent.to_string())
                        }));
                    }
                    names.push(span.name);
                }
            }
        }
    }
    let operations: Vec<&str> = {
        let mut operations: Vec<&str> = names
            .iter()
            .map(|name| name.split(' ').next().unwrap())
            .collect();
        operations.sort_unstable();
        operations
    };
    assert_eq!(
        operations,
        [
            attr::OP_CHAT,
            attr::OP_CHAT,
            attr::OP_EXECUTE_TOOL,
            attr::OP_INVOKE_AGENT
        ]
    );
    assert!(names.contains(&format!("{} write_file", attr::OP_EXECUTE_TOOL)));
    assert!(names.contains(&format!("{} tracer", attr::OP_INVOKE_AGENT)));
}
