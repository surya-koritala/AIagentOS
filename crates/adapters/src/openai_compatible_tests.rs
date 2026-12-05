//! wiremock tests for the generic OpenAI-compatible adapter, its presets,
//! model discovery and the shared response parser's tolerance of server
//! differences. No live server is contacted.

use crate::local::LocalLlmAdapter;
use crate::openai_compatible::{
    OpenAiCompatibleAdapter, GLYD_DEFAULT_BASE_URL, LLAMACPP_DEFAULT_BASE_URL, OPENROUTER_BASE_URL,
};
use crate::vllm::VllmAdapter;
use kernel::connector::*;
use kernel::ConnectorError;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn models(server: &MockServer, body: Value) {
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

async fn chat(server: &MockServer, body: Value) {
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

fn base(server: &MockServer) -> String {
    format!("{}/v1", server.uri())
}

fn tool() -> ToolDefinition {
    ToolDefinition {
        name: "read_file".into(),
        description: "Read a file".into(),
        parameters: json!({"type":"object","properties":{"path":{"type":"string"}}}),
    }
}

/// An address nothing listens on: bind, note the port, release it.
fn refused_base_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("http://127.0.0.1:{port}/v1")
}

// ---- Discovery: each server's own field names ----

#[tokio::test]
async fn discovery_reads_vllm_max_model_len() {
    let server = MockServer::start().await;
    models(
        &server,
        json!({"object":"list","data":[{
            "id":"meta-llama/Llama-3.1-8B-Instruct","object":"model","owned_by":"vllm",
            "root":"meta-llama/Llama-3.1-8B-Instruct","max_model_len":8192
        }]}),
    )
    .await;
    let adapter = OpenAiCompatibleAdapter::new(base(&server), "meta-llama/Llama-3.1-8B-Instruct");
    let listed = adapter.list_models().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].context_window, Some(8192));
    assert_eq!(listed[0].capabilities.context_window, Some(8192));
    assert_eq!(listed[0].source, ModelSource::Discovered);
    assert!(adapter.capabilities().model_discovery);
    // Once discovered, the adapter's own capability view carries the window.
    assert_eq!(adapter.capabilities().context_window, Some(8192));
}

#[tokio::test]
async fn discovery_reads_llamacpp_meta_and_prefers_the_running_context_from_props() {
    let server = MockServer::start().await;
    models(
        &server,
        json!({"object":"list","data":[{
            "id":"qwen2.5-coder-7b-q4_k_m.gguf","object":"model","owned_by":"llamacpp",
            "meta":{"vocab_type":2,"n_vocab":151936,"n_ctx_train":32768,"n_embd":3584,"size":4683073536_u64}
        }]}),
    )
    .await;
    // Without /props the training window is all that is known.
    let plain = OpenAiCompatibleAdapter::new(base(&server), "qwen2.5-coder-7b-q4_k_m.gguf");
    assert_eq!(
        plain.list_models().await.unwrap()[0].context_window,
        Some(32768)
    );

    Mock::given(method("GET"))
        .and(path("/props"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "default_generation_settings":{"n_ctx":4096,"params":{"n_predict":-1}},
            "total_slots":1
        })))
        .mount(&server)
        .await;
    let preset = OpenAiCompatibleAdapter::llamacpp("qwen2.5-coder-7b-q4_k_m.gguf")
        .with_base_url(base(&server));
    let listed = preset.list_models().await.unwrap();
    assert_eq!(listed[0].context_window, Some(4096));
    assert!(listed[0].capabilities.json_schema_output);
}

#[tokio::test]
async fn discovery_reads_openrouter_limits_and_supported_parameters() {
    let server = MockServer::start().await;
    models(
        &server,
        json!({"data":[
            {"id":"vendor/tool-model","name":"Tool Model","context_length":131072,
             "architecture":{"input_modalities":["text","image"],"output_modalities":["text"]},
             "top_provider":{"context_length":65536,"max_completion_tokens":8192,"is_moderated":false},
             "supported_parameters":["tools","tool_choice","structured_outputs","reasoning","max_tokens"]},
            {"id":"vendor/plain-model","context_length":"4096",
             "architecture":{"input_modalities":["text"]},
             "top_provider":{"context_length":4096,"max_completion_tokens":null},
             "supported_parameters":["max_tokens","temperature"]}
        ]}),
    )
    .await;
    let adapter = OpenAiCompatibleAdapter::openrouter("sk-test", "vendor/plain-model")
        .with_base_url(base(&server));
    let listed = adapter.list_models().await.unwrap();
    let capable = listed.iter().find(|m| m.id == "vendor/tool-model").unwrap();
    assert_eq!(capable.context_window, Some(131072));
    assert_eq!(capable.capabilities.max_output_tokens, Some(8192));
    assert!(capable.capabilities.tool_calls);
    assert!(capable.capabilities.json_schema_output);
    assert!(capable.capabilities.vision);
    assert!(capable.capabilities.reasoning_content);
    let plain = listed
        .iter()
        .find(|m| m.id == "vendor/plain-model")
        .unwrap();
    assert_eq!(plain.context_window, Some(4096));
    assert_eq!(plain.capabilities.max_output_tokens, None);
    assert!(!plain.capabilities.tool_calls);
    assert!(!plain.capabilities.parallel_tool_calls);
    assert!(!plain.capabilities.json_schema_output);
    assert!(!plain.capabilities.vision);
    // The configured model's discovered limits now drive tier selection.
    assert!(!adapter.capabilities().tool_calls);
    assert_eq!(
        ToolCallTier::select(ToolMode::Auto, &adapter.capabilities()),
        ToolCallTier::Prompt
    );
}

#[tokio::test]
async fn discovery_reads_glyd_model_as_typed_with_max_model_len() {
    let server = MockServer::start().await;
    // Glyd lists the one served model under the name it was started with and
    // reports the context as `max_model_len`.
    models(
        &server,
        json!({"object":"list","data":[{
            "id":"Qwen/Qwen3.5-9B:linnet","object":"model","owned_by":"glyd",
            "max_model_len":4096,"type":"model","display_name":"Qwen3.5-9B","created_at":"2026-01-01T00:00:00Z"
        }]}),
    )
    .await;
    let adapter =
        OpenAiCompatibleAdapter::glyd("Qwen/Qwen3.5-9B:linnet").with_base_url(base(&server));
    let info = adapter.model_info("Qwen/Qwen3.5-9B:linnet").await;
    assert_eq!(info.context_window, Some(4096));
    assert_eq!(info.source, ModelSource::Discovered);
    assert!(info.capabilities.tool_calls);
    assert!(info.capabilities.json_schema_output);
    assert!(info.capabilities.reasoning_content);
    let session = adapter.create_session().await.unwrap();
    assert_eq!(session.model_info().unwrap().context_window, Some(4096));
    // Later sessions reuse the listing; an explicit listing refreshes it.
    assert_eq!(adapter.model_info("Qwen/Qwen3.5-9B:linnet").await, info);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    adapter.list_models().await.unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn discovery_accepts_bare_arrays_and_skips_entries_without_an_id() {
    let server = MockServer::start().await;
    models(
        &server,
        json!([{"id":"a","context_window":1000},{"object":"model"},{"id":""},{"name":"b","n_ctx":2000}]),
    )
    .await;
    let adapter = OpenAiCompatibleAdapter::new(base(&server), "a");
    let listed = adapter.list_models().await.unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|m| (m.id.as_str(), m.context_window))
            .collect::<Vec<_>>(),
        vec![("a", Some(1000)), ("b", Some(2000))]
    );
}

#[tokio::test]
async fn a_configured_model_missing_from_the_listing_is_still_described() {
    let server = MockServer::start().await;
    models(
        &server,
        json!({"data":[{"id":"other","max_model_len":2048}]}),
    )
    .await;
    let adapter = OpenAiCompatibleAdapter::new(base(&server), "alias");
    let listed = adapter.list_models().await.unwrap();
    assert_eq!(listed.len(), 2);
    let alias = listed.iter().find(|m| m.id == "alias").unwrap();
    assert_eq!(alias.context_window, None);
    assert_eq!(alias.source, ModelSource::Default);
}

// ---- Discovery failure is not fatal ----

#[tokio::test]
async fn discovery_failure_falls_back_to_default_then_configured_values() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    let adapter = OpenAiCompatibleAdapter::new(base(&server), "m");
    assert!(adapter.list_models().await.is_err());
    let info = adapter.model_info("m").await;
    assert_eq!(info.source, ModelSource::Default);
    assert_eq!(info.context_window, None);
    assert!(info.capabilities.tool_calls);

    let configured =
        OpenAiCompatibleAdapter::new(base(&server), "m").with_overrides(CapabilityOverrides {
            context_window: Some(2048),
            tool_calls: Some(false),
            json_schema_output: Some(true),
            ..Default::default()
        });
    let info = configured.model_info("m").await;
    assert_eq!(info.source, ModelSource::Configured);
    assert_eq!(info.context_window, Some(2048));
    assert!(!info.capabilities.tool_calls);
    assert!(info.capabilities.json_schema_output);
}

#[tokio::test]
async fn discovery_of_a_malformed_listing_and_an_unreachable_server_is_an_error_not_a_panic() {
    let server = MockServer::start().await;
    models(&server, json!({"unexpected":true})).await;
    let adapter = OpenAiCompatibleAdapter::new(base(&server), "m");
    assert!(matches!(
        adapter.list_models().await,
        Err(ConnectorError::ProtocolError(_))
    ));
    assert_eq!(adapter.model_info("m").await.source, ModelSource::Default);

    let unreachable = OpenAiCompatibleAdapter::new(refused_base_url(), "m");
    assert!(unreachable.list_models().await.is_err());
    assert!(!unreachable.is_available().await);
    assert_eq!(
        unreachable.model_info("m").await.source,
        ModelSource::Default
    );
}

#[tokio::test]
async fn configured_overrides_win_over_discovered_values() {
    let server = MockServer::start().await;
    models(
        &server,
        json!({"data":[{"id":"m","context_length":131072,"supported_parameters":["tools","structured_outputs"]}]}),
    )
    .await;
    let adapter =
        OpenAiCompatibleAdapter::new(base(&server), "m").with_overrides(CapabilityOverrides {
            context_window: Some(8192),
            tool_calls: Some(false),
            json_schema_output: Some(false),
            ..Default::default()
        });
    let info = adapter.model_info("m").await;
    assert_eq!(info.context_window, Some(8192));
    assert!(!info.capabilities.tool_calls);
    assert!(!info.capabilities.json_schema_output);
    assert_eq!(info.source, ModelSource::Configured);
    let listed = adapter.list_models().await.unwrap();
    assert_eq!(listed[0], info);
}

// ---- Presets ----

#[tokio::test]
async fn presets_are_thin_configurations_of_the_generic_adapter() {
    let glyd = OpenAiCompatibleAdapter::glyd("m");
    assert_eq!(glyd.id(), "glyd");
    assert_eq!(glyd.base_url(), GLYD_DEFAULT_BASE_URL);
    assert_eq!(GLYD_DEFAULT_BASE_URL, "http://127.0.0.1:8000/v1");
    assert_eq!(glyd.provider_type(), ProviderType::Local);
    assert_eq!(glyd.capabilities().api_family, "openai-compatible-v1");

    let openrouter = OpenAiCompatibleAdapter::openrouter("sk-test", "vendor/m");
    assert_eq!(openrouter.id(), "openrouter");
    assert_eq!(openrouter.base_url(), OPENROUTER_BASE_URL);
    assert_eq!(OPENROUTER_BASE_URL, "https://openrouter.ai/api/v1");
    assert_eq!(openrouter.provider_type(), ProviderType::Cloud);

    let llamacpp = OpenAiCompatibleAdapter::llamacpp("m");
    assert_eq!(llamacpp.id(), "llamacpp");
    assert_eq!(llamacpp.base_url(), LLAMACPP_DEFAULT_BASE_URL);
    assert_eq!(llamacpp.provider_type(), ProviderType::Local);

    let generic = OpenAiCompatibleAdapter::new("https://models.example.test/v1", "m");
    assert_eq!(generic.id(), "openai-compatible");
    assert_eq!(generic.provider_type(), ProviderType::Cloud);
    assert_eq!(
        OpenAiCompatibleAdapter::new("http://[::1]:9000/v1", "m").provider_type(),
        ProviderType::Local
    );
    assert_eq!(
        OpenAiCompatibleAdapter::new("http://localhost:9000/v1", "m").provider_type(),
        ProviderType::Local
    );
}

#[tokio::test]
async fn preset_sends_its_key_as_a_bearer_token_and_the_configured_model() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(header("authorization", "Bearer sk-test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices":[{"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}
        })))
        .expect(1)
        .mount(&server)
        .await;
    let adapter =
        OpenAiCompatibleAdapter::openrouter("sk-test", "vendor/m").with_base_url(base(&server));
    let session = adapter.create_session().await.unwrap();
    let response = session
        .send_with_options(
            vec![StandardMessage::user("hi")],
            &[tool()],
            LlmRequestOptions {
                max_output_tokens: Some(64),
                timeout: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(response.content, "hello");
    assert_eq!(response.usage, LlmUsage::reported(3, 1, 0));
    assert!(session.enforces_max_output_tokens());
    let body: Value =
        serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
    assert_eq!(body["model"], "vendor/m");
    assert_eq!(body["max_tokens"], 64);
    assert_eq!(body["tools"][0]["function"]["name"], "read_file");
}

#[tokio::test]
async fn glyd_preset_says_the_server_is_not_running_and_how_to_start_it() {
    let adapter =
        OpenAiCompatibleAdapter::glyd("Qwen/Qwen3.5-9B:linnet").with_base_url(refused_base_url());
    let session = adapter.create_session().await.unwrap();
    for streaming in [false, true] {
        let error = if streaming {
            session
                .send_streaming_controlled(
                    vec![StandardMessage::user("hi")],
                    &[],
                    LlmRequestOptions::default(),
                    &CancellationToken::new(),
                )
                .await
                .unwrap_err()
        } else {
            session
                .send(vec![StandardMessage::user("hi")])
                .await
                .unwrap_err()
        };
        assert!(matches!(error, ConnectorError::ConnectionFailed(_)));
        let message = error.to_string();
        assert!(
            message.contains("the local Glyd server is not running"),
            "{message}"
        );
        assert!(message.contains("glyd serve"), "{message}");
        assert!(message.contains(adapter.base_url()), "{message}");
        // Still a transient failure, so starting the server and retrying works.
        assert!(is_transient(&error));
    }
}

#[tokio::test]
async fn a_generic_endpoint_reports_the_plain_transport_error() {
    let adapter = OpenAiCompatibleAdapter::new(refused_base_url(), "m");
    let error = adapter
        .create_session()
        .await
        .unwrap()
        .send(vec![StandardMessage::user("hi")])
        .await
        .unwrap_err();
    assert!(matches!(error, ConnectorError::ConnectionFailed(_)));
    assert!(!error.to_string().contains("Glyd"));
}

#[tokio::test]
async fn glyd_preset_does_not_blame_the_server_for_an_http_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503).set_body_string("loading"))
        .mount(&server)
        .await;
    let adapter = OpenAiCompatibleAdapter::glyd("m").with_base_url(base(&server));
    let error = adapter
        .create_session()
        .await
        .unwrap()
        .send(vec![StandardMessage::user("hi")])
        .await
        .unwrap_err();
    assert!(!error.to_string().contains("not running"), "{error}");
}

// ---- Constrained output ----

#[tokio::test]
async fn structured_send_requests_a_json_schema_reply_without_native_tools() {
    let server = MockServer::start().await;
    chat(
        &server,
        json!({"choices":[{"message":{"role":"assistant","content":"{\"final\":\"ok\"}"},"finish_reason":"stop"}]}),
    )
    .await;
    let output = StructuredOutput::new("agent_reply", json!({"anyOf":[{"type":"object"}]}));
    for adapter in [
        Box::new(OpenAiCompatibleAdapter::new(base(&server), "m")) as Box<dyn LlmProviderAdapter>,
        Box::new(
            VllmAdapter::new(String::new())
                .with_base_url(base(&server))
                .with_model("m".into()),
        ),
    ] {
        let response = adapter
            .create_session()
            .await
            .unwrap()
            .send_structured(
                vec![StandardMessage::user("hi")],
                &output,
                LlmRequestOptions::default(),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(response.content, "{\"final\":\"ok\"}");
    }
    for request in server.received_requests().await.unwrap() {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(body["response_format"]["type"], "json_schema");
        assert_eq!(
            body["response_format"]["json_schema"]["name"],
            "agent_reply"
        );
        assert_eq!(
            body["response_format"]["json_schema"]["schema"],
            output.schema
        );
        assert!(body.get("tools").is_none());
    }
}

// ---- Parser differences between servers ----

async fn reply(message: Value, finish_reason: &str) -> LlmResponse {
    let server = MockServer::start().await;
    chat(
        &server,
        json!({"choices":[{"message":message,"finish_reason":finish_reason}]}),
    )
    .await;
    OpenAiCompatibleAdapter::new(base(&server), "m")
        .create_session()
        .await
        .unwrap()
        .send_with_tools(vec![StandardMessage::user("hi")], &[tool()])
        .await
        .unwrap()
}

#[tokio::test]
async fn tool_arguments_may_be_an_object_instead_of_a_string() {
    let response = reply(
        json!({"role":"assistant","content":null,"tool_calls":[
            {"id":"call_a","type":"function","function":{"name":"read_file","arguments":{"path":"/tmp/x"}}}
        ]}),
        "tool_calls",
    )
    .await;
    assert_eq!(response.tool_calls.len(), 1);
    assert_eq!(response.tool_calls[0].arguments, json!({"path":"/tmp/x"}));
    assert!(response.tool_calls[0].malformed.is_none());
}

#[tokio::test]
async fn non_object_arguments_are_flagged_for_the_model_not_fatal() {
    let response = reply(
        json!({"role":"assistant","content":"","tool_calls":[
            {"id":"call_a","type":"function","function":{"name":"read_file","arguments":["/tmp/x"]}}
        ]}),
        "tool_calls",
    )
    .await;
    let malformed = response.tool_calls[0].malformed.as_ref().unwrap();
    assert_eq!(malformed.error, "arguments must be a JSON object");
    assert_eq!(response.tool_calls[0].arguments, json!({}));
}

#[tokio::test]
async fn a_missing_or_empty_tool_call_id_is_synthesised_and_unique() {
    let response = reply(
        json!({"role":"assistant","content":null,"tool_calls":[
            {"type":"function","function":{"name":"read_file","arguments":"{\"path\":\"a\"}"}},
            {"id":"","function":{"name":"read_file","arguments":"{\"path\":\"b\"}"}},
            {"id":null,"type":"function","function":{"name":"read_file","arguments":"{\"path\":\"c\"}"}}
        ]}),
        "tool_calls",
    )
    .await;
    assert_eq!(response.tool_calls.len(), 3);
    let ids: std::collections::HashSet<_> = response
        .tool_calls
        .iter()
        .map(|call| call.id.clone())
        .collect();
    assert_eq!(ids.len(), 3);
    assert!(ids.iter().all(|id| id.starts_with("call_") && id.len() > 5));
    assert_eq!(response.tool_calls[1].arguments, json!({"path":"b"}));
}

#[tokio::test]
async fn finish_reason_stop_with_tool_calls_is_reported_as_tool_calls() {
    let with_calls = reply(
        json!({"role":"assistant","content":"","tool_calls":[
            {"id":"call_a","type":"function","function":{"name":"read_file","arguments":"{}"}}
        ]}),
        "stop",
    )
    .await;
    assert_eq!(with_calls.finish_reason.as_deref(), Some("tool_calls"));
    assert_eq!(with_calls.tool_calls.len(), 1);

    // The reverse mismatch stays as the server sent it: no call is invented.
    let without_calls = reply(json!({"role":"assistant","content":"done"}), "tool_calls").await;
    assert_eq!(without_calls.finish_reason.as_deref(), Some("tool_calls"));
    assert!(without_calls.tool_calls.is_empty());
    assert_eq!(without_calls.content, "done");
}

#[tokio::test]
async fn content_may_be_a_list_of_text_parts() {
    let response = reply(
        json!({"role":"assistant","content":[{"type":"text","text":"Hello "},{"type":"text","text":"there"}]}),
        "stop",
    )
    .await;
    assert_eq!(response.content, "Hello there");
}

#[tokio::test]
async fn a_tool_call_written_only_in_reasoning_content_is_not_a_tool_call() {
    let response = reply(
        json!({"role":"assistant","content":"The file is short.",
               "reasoning_content":"I could call {\"tool\":\"read_file\",\"arguments\":{\"path\":\"/etc/passwd\"}}"}),
        "stop",
    )
    .await;
    assert!(response.tool_calls.is_empty());
    assert_eq!(response.content, "The file is short.");
    // Nothing from the reasoning field leaks into what the executor scans.
    assert!(kernel::function_calling::parse_tool_calls(&response.content).is_empty());
}

fn sse(events: &[Value]) -> String {
    let mut body = String::new();
    for event in events {
        body.push_str(&format!("data: {event}\n\n"));
    }
    body.push_str("data: [DONE]\n\n");
    body
}

async fn streamed(events: &[Value]) -> (LlmResponse, Vec<String>) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse(events)),
        )
        .mount(&server)
        .await;
    let (sender, mut receiver) = tokio::sync::mpsc::channel(64);
    let response = OpenAiCompatibleAdapter::new(base(&server), "m")
        .create_session()
        .await
        .unwrap()
        .send_streaming_events_controlled(
            vec![StandardMessage::user("hi")],
            &[tool()],
            LlmRequestOptions::default(),
            &CancellationToken::new(),
            ProviderEventSink::new(sender),
        )
        .await
        .unwrap();
    let mut deltas = Vec::new();
    while let Ok(ProviderStreamEvent::TextDelta(text)) = receiver.try_recv() {
        deltas.push(text);
    }
    (response, deltas)
}

#[tokio::test]
async fn streamed_tool_calls_tolerate_missing_ids_object_arguments_and_stop() {
    let (response, deltas) = streamed(&[
        json!({"choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[
            {"type":"function","function":{"name":"read_file","arguments":{"path":"/tmp/x"}}}
        ]}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
    ])
    .await;
    assert!(deltas.is_empty());
    assert_eq!(response.tool_calls.len(), 1);
    assert!(response.tool_calls[0].id.starts_with("call_"));
    assert_eq!(response.tool_calls[0].name, "read_file");
    assert_eq!(response.tool_calls[0].arguments, json!({"path":"/tmp/x"}));
    assert_eq!(response.finish_reason.as_deref(), Some("tool_calls"));
}

#[tokio::test]
async fn streamed_reasoning_content_is_neither_shown_nor_scanned() {
    let (response, deltas) = streamed(&[
        json!({"choices":[{"index":0,"delta":{"reasoning_content":"call {\"tool\":\"read_file\",\"arguments\":{}}"}}]}),
        json!({"choices":[{"index":0,"delta":{"content":"Done."}}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
    ])
    .await;
    assert_eq!(deltas, vec!["Done.".to_string()]);
    assert_eq!(response.content, "Done.");
    assert!(response.tool_calls.is_empty());
}

// ---- vLLM keeps working, and gains discovery ----

#[tokio::test]
async fn vllm_adapter_discovers_models_from_its_listing() {
    let server = MockServer::start().await;
    models(
        &server,
        json!({"object":"list","data":[{"id":"served","object":"model","max_model_len":16384}]}),
    )
    .await;
    let adapter = VllmAdapter::new(String::new())
        .with_base_url(base(&server))
        .with_model("served".into());
    assert!(adapter.capabilities().model_discovery);
    assert!(adapter.capabilities().tool_calls);
    let info = adapter.model_info("served").await;
    assert_eq!(info.context_window, Some(16384));
    assert_eq!(info.source, ModelSource::Discovered);
    // A model the server does not list falls back to adapter defaults.
    let unknown = adapter.model_info("other").await;
    assert_eq!(unknown.source, ModelSource::Default);
    assert_eq!(unknown.context_window, None);
}

// ---- Ollama ----

async fn ollama(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"models":[
            {"name":"qwen3:8b","model":"qwen3:8b","size":5225388164_u64},
            {"name":"llava:7b","model":"llava:7b"}
        ]})))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .and(wiremock::matchers::body_partial_json(json!({"model":"qwen3:8b"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "parameters":"temperature 0.6\nnum_ctx                        8192\nstop \"<|im_end|>\"",
            "model_info":{"general.architecture":"qwen3","qwen3.context_length":40960},
            "capabilities":["completion","tools","thinking"]
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .and(wiremock::matchers::body_partial_json(
            json!({"model":"llava:7b"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "model_info":{"general.architecture":"llama","llama.context_length":32768},
            "capabilities":["completion","vision"]
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn ollama_discovery_reads_tags_and_show_for_context_and_capabilities() {
    let server = MockServer::start().await;
    ollama(&server).await;
    let adapter = LocalLlmAdapter::new(server.uri(), "qwen3:8b".into());
    assert!(adapter.capabilities().model_discovery);
    let listed = adapter.list_models().await.unwrap();
    assert_eq!(listed.len(), 2);
    let qwen = listed.iter().find(|m| m.id == "qwen3:8b").unwrap();
    // The Modelfile's num_ctx is what the runner uses, not the architecture's.
    assert_eq!(qwen.context_window, Some(8192));
    assert!(qwen.capabilities.tool_calls);
    assert!(qwen.capabilities.reasoning_content);
    assert!(!qwen.capabilities.vision);
    assert_eq!(qwen.source, ModelSource::Discovered);
    let llava = listed.iter().find(|m| m.id == "llava:7b").unwrap();
    assert_eq!(llava.context_window, Some(32768));
    assert!(!llava.capabilities.tool_calls);
    assert!(llava.capabilities.vision);
}

#[tokio::test]
async fn ollama_discovery_failure_falls_back_to_defaults() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/tags"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let adapter = LocalLlmAdapter::new(server.uri(), "m".into());
    assert!(adapter.list_models().await.is_err());
    let info = adapter.model_info("m").await;
    assert_eq!(info.source, ModelSource::Default);
    assert_eq!(info.context_window, None);
    assert!(info.capabilities.tool_calls);
}

#[tokio::test]
async fn ollama_sends_num_ctx_only_when_a_context_window_is_configured() {
    let server = MockServer::start().await;
    ollama(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message":{"role":"assistant","content":"hi"},"done":true,
            "prompt_eval_count":2,"eval_count":1
        })))
        .mount(&server)
        .await;
    let plain = LocalLlmAdapter::new(server.uri(), "qwen3:8b".into());
    plain
        .create_session()
        .await
        .unwrap()
        .send(vec![StandardMessage::user("hi")])
        .await
        .unwrap();
    let configured =
        LocalLlmAdapter::new(server.uri(), "qwen3:8b".into()).with_overrides(CapabilityOverrides {
            context_window: Some(16384),
            ..Default::default()
        });
    // Configuration wins over the Modelfile value that discovery reports.
    let info = configured.model_info("qwen3:8b").await;
    assert_eq!(info.context_window, Some(16384));
    assert_eq!(info.source, ModelSource::Configured);
    configured
        .create_session()
        .await
        .unwrap()
        .send_with_options(
            vec![StandardMessage::user("hi")],
            &[],
            LlmRequestOptions {
                max_output_tokens: Some(32),
                timeout: None,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let bodies: Vec<Value> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == "/api/chat")
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect();
    assert_eq!(bodies.len(), 2);
    assert!(bodies[0].get("options").is_none());
    assert_eq!(bodies[1]["options"]["num_ctx"], 16384);
    assert_eq!(bodies[1]["options"]["num_predict"], 32);
}

#[tokio::test]
async fn ollama_structured_send_puts_the_schema_in_format() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message":{"role":"assistant","content":"{\"final\":\"ok\"}"},"done":true
        })))
        .mount(&server)
        .await;
    let output = StructuredOutput::new("agent_reply", json!({"anyOf":[{"type":"object"}]}));
    let response = LocalLlmAdapter::new(server.uri(), "m".into())
        .create_session()
        .await
        .unwrap()
        .send_structured(
            vec![StandardMessage::user("hi")],
            &output,
            LlmRequestOptions::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(response.content, "{\"final\":\"ok\"}");
    let body: Value =
        serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
    assert_eq!(body["format"], output.schema);
    assert!(body.get("tools").is_none());
    assert_eq!(body["stream"], false);
}

#[tokio::test]
async fn ollama_tool_calls_accept_objects_strings_and_missing_ids() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message":{"role":"assistant","content":"","tool_calls":[
                {"function":{"name":"read_file","arguments":{"path":"a"}}},
                {"id":"given","function":{"name":"read_file","arguments":"{\"path\":\"b\"}"}},
                {"function":{"name":"read_file","arguments":"not json"}}
            ]},"done":true
        })))
        .mount(&server)
        .await;
    let response = LocalLlmAdapter::new(server.uri(), "m".into())
        .create_session()
        .await
        .unwrap()
        .send_with_tools(vec![StandardMessage::user("hi")], &[tool()])
        .await
        .unwrap();
    assert_eq!(response.tool_calls.len(), 3);
    assert!(response.tool_calls[0].id.starts_with("call_"));
    assert_eq!(response.tool_calls[0].arguments, json!({"path":"a"}));
    assert_eq!(response.tool_calls[1].id, "given");
    assert_eq!(response.tool_calls[1].arguments, json!({"path":"b"}));
    assert!(response.tool_calls[2].malformed.is_some());
    assert_ne!(response.tool_calls[0].id, response.tool_calls[2].id);
}

/// A strict schema whose property order is not alphabetical.
const ORDERED_SCHEMA: &str = r#"{"type":"object","properties":{"summary":{"type":"string"},"steps":{"type":"array","minItems":1,"items":{"type":"object","properties":{"title":{"type":"string"},"detail":{"type":"string"}},"required":["title","detail"],"additionalProperties":false}}},"required":["summary","steps"],"additionalProperties":false}"#;

#[tokio::test]
async fn structured_send_keeps_the_declared_property_order_and_sets_strict() {
    let server = MockServer::start().await;
    chat(
        &server,
        json!({"choices":[{"message":{"role":"assistant","content":"{}"},"finish_reason":"stop"}]}),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "message":{"role":"assistant","content":"{}"},"done":true
        })))
        .mount(&server)
        .await;
    let output = StructuredOutput::from_ordered_text("plan", ORDERED_SCHEMA).unwrap();
    assert!(output.strict, "every property required, none additional");
    for adapter in [
        Box::new(OpenAiCompatibleAdapter::new(base(&server), "m")) as Box<dyn LlmProviderAdapter>,
        Box::new(
            VllmAdapter::new(String::new())
                .with_base_url(base(&server))
                .with_model("m".into()),
        ),
        Box::new(LocalLlmAdapter::new(server.uri(), "m".into())),
    ] {
        adapter
            .create_session()
            .await
            .unwrap()
            .send_structured(
                vec![StandardMessage::user("hi")],
                &output,
                LlmRequestOptions::default(),
                &CancellationToken::new(),
            )
            .await
            .unwrap();
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        // The bytes on the wire, not a re-parsed value: order is the point.
        let text = String::from_utf8(request.body.clone()).unwrap();
        assert!(
            text.contains(ORDERED_SCHEMA),
            "the schema must be sent as written: {text}"
        );
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        if request.url.path().ends_with("/chat/completions") {
            assert_eq!(body["response_format"]["json_schema"]["strict"], true);
            assert_eq!(
                body["response_format"]["json_schema"]["schema"],
                output.schema
            );
            assert_eq!(body["messages"][0]["content"], "hi");
        } else {
            assert_eq!(body["format"], output.schema);
        }
    }
}

#[tokio::test]
async fn a_loose_schema_is_not_marked_strict() {
    let server = MockServer::start().await;
    chat(
        &server,
        json!({"choices":[{"message":{"role":"assistant","content":"{}"},"finish_reason":"stop"}]}),
    )
    .await;
    let output = StructuredOutput::from_ordered_text(
        "loose",
        r#"{"type":"object","properties":{"b":{"type":"string"},"a":{"type":"string"}},"required":["b"]}"#,
    )
    .unwrap();
    assert!(!output.strict);
    OpenAiCompatibleAdapter::new(base(&server), "m")
        .create_session()
        .await
        .unwrap()
        .send_structured(
            vec![StandardMessage::user("hi")],
            &output,
            LlmRequestOptions::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
    assert!(body["response_format"]["json_schema"]
        .get("strict")
        .is_none());
}

#[tokio::test]
async fn payment_required_names_the_registered_provider_and_says_no_credits() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(402).set_body_json(json!({
            "error": {"message": "This request requires more credits", "code": 402}
        })))
        .mount(&server)
        .await;
    let error = VllmAdapter::new(String::new())
        .with_id("gateway-example")
        .with_base_url(base(&server))
        .with_model("m".into())
        .create_session()
        .await
        .unwrap()
        .send(vec![StandardMessage::user("hi")])
        .await
        .unwrap_err();
    let text = error.to_string();
    assert!(text.contains("provider account has no credits"), "{text}");
    assert!(
        matches!(&error, ConnectorError::Authorization(context) if context.provider == "gateway-example"),
        "{error:?}"
    );
    assert!(!kernel::connector::is_transient(&error));
}

#[tokio::test]
async fn openrouter_listing_reports_explicit_caching_and_the_reasoning_object() {
    let server = MockServer::start().await;
    models(
        &server,
        json!({"data":[
            {"id":"vendor/cached","supported_parameters":["tools","reasoning"],
             "pricing":{"prompt":"0.000001","input_cache_read":"0.0000001","input_cache_write":"0.00000125"}},
            {"id":"vendor/auto-cache","supported_parameters":["tools","reasoning_effort"],
             "pricing":{"prompt":"0.000001","input_cache_read":"0.0000005"}},
            {"id":"vendor/plain","supported_parameters":["tools"],
             "pricing":{"prompt":"0.000001","input_cache_write":"0"}}
        ]}),
    )
    .await;
    let adapter = OpenAiCompatibleAdapter::openrouter("sk-test", "vendor/cached")
        .with_base_url(base(&server));
    let listed = adapter.list_models().await.unwrap();
    let find = |id: &str| {
        listed
            .iter()
            .find(|m| m.id == id)
            .unwrap()
            .capabilities
            .clone()
    };
    assert!(find("vendor/cached").prompt_caching);
    assert_eq!(
        find("vendor/cached").reasoning_effort,
        ReasoningEffortParameter::Reasoning
    );
    // Automatic caches price only reads: no breakpoints are needed.
    assert!(!find("vendor/auto-cache").prompt_caching);
    assert_eq!(
        find("vendor/auto-cache").reasoning_effort,
        ReasoningEffortParameter::ReasoningEffort
    );
    assert!(!find("vendor/plain").prompt_caching);
    assert_eq!(
        find("vendor/plain").reasoning_effort,
        ReasoningEffortParameter::None
    );
}

#[tokio::test]
async fn resolved_cache_breakpoints_and_effort_reach_the_body_and_cache_usage_is_read() {
    let server = MockServer::start().await;
    chat(
        &server,
        json!({
            "choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":5000,"completion_tokens":7,"total_tokens":5007,
                     "prompt_tokens_details":{"cached_tokens":4000,"cache_write_tokens":900}}
        }),
    )
    .await;
    let adapter = OpenAiCompatibleAdapter::openrouter("sk-test", "vendor/cached")
        .with_base_url(base(&server));
    let capabilities = ProviderCapabilities {
        prompt_caching: true,
        reasoning_effort: ReasoningEffortParameter::Reasoning,
        ..adapter.capabilities()
    };
    let options = LlmRequestOptions {
        reasoning_effort: Some(ReasoningEffort::Medium),
        prompt_cache: true,
        ..Default::default()
    }
    .resolved_for(&capabilities);
    let session = adapter.create_session().await.unwrap();
    let response = session
        .send_with_options(
            vec![
                StandardMessage::system("stable system prompt"),
                StandardMessage::user("first"),
                StandardMessage::assistant("answer"),
                StandardMessage::user("second"),
            ],
            &[tool()],
            options,
        )
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
    let ephemeral = json!({"type": "ephemeral"});
    assert_eq!(
        body["messages"][0]["content"][0]["text"],
        "stable system prompt"
    );
    assert_eq!(
        body["messages"][0]["content"][0]["cache_control"],
        ephemeral
    );
    assert_eq!(body["messages"][1]["content"], "first");
    assert_eq!(
        body["messages"][3]["content"][0]["cache_control"],
        ephemeral
    );
    assert_eq!(body["reasoning"], json!({"effort": "medium"}));
    assert!(body.get("reasoning_effort").is_none());

    assert_eq!(response.usage.input_tokens, 5000);
    assert_eq!(response.usage.cached_tokens, 4000);
    assert_eq!(response.usage.cache_write_tokens, 900);
}

#[tokio::test]
async fn a_model_without_the_capabilities_gets_neither_and_streamed_cache_usage_is_read() {
    let server = MockServer::start().await;
    let sse = concat!(
        "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":null}]}\n\n",
        "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":2,\"total_tokens\":102,",
        "\"prompt_tokens_details\":{\"cached_tokens\":60,\"cache_write_tokens\":30}}}\n\n",
        "data: [DONE]\n\n"
    );
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(sse),
        )
        .mount(&server)
        .await;
    let adapter = OpenAiCompatibleAdapter::new(base(&server), "plain");
    let options = LlmRequestOptions {
        reasoning_effort: Some(ReasoningEffort::High),
        prompt_cache: true,
        ..Default::default()
    }
    .resolved_for(&adapter.capabilities());
    let session = adapter.create_session().await.unwrap();
    let response = session
        .send_streaming_controlled(
            vec![StandardMessage::system("s"), StandardMessage::user("u")],
            &[],
            options,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let text =
        String::from_utf8(server.received_requests().await.unwrap()[0].body.clone()).unwrap();
    assert!(!text.contains("cache_control"), "{text}");
    assert!(!text.contains("reasoning"), "{text}");
    assert_eq!(response.usage.cached_tokens, 60);
    assert_eq!(response.usage.cache_write_tokens, 30);
}
