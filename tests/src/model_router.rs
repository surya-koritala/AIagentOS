//! Capability-aware routing through the whole kernel: context clamping from
//! discovered windows, the three tool-calling tiers, reasoning-block
//! handling and the soft tool limit. Providers are wiremock servers behind
//! the generic OpenAI-compatible adapter; no live model is involved.

use std::sync::Arc;

use adapters::openai_compatible::OpenAiCompatibleAdapter;
use kernel::connector::*;
use kernel::observability::ObservabilityEngine;
use kernel::sandbox::SandboxManager;
use kernel::{AgentConfig, AgentHandle, AgentKernelImpl, Priority};
use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const PROVIDER: &str = "openai-compatible";
const MODEL: &str = "fixture-model";

fn completion(message: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "choices": [{"message": message, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    }))
}

fn text(content: &str) -> ResponseTemplate {
    completion(json!({"role": "assistant", "content": content}))
}

/// Requests that already carry a tool result, in either wire form: a `tool`
/// role message (native and prompt tiers) or a flattened user turn (the
/// constrained tier).
fn has_tool_result(request: &Request) -> bool {
    let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
    body["messages"].as_array().is_some_and(|messages| {
        messages.iter().any(|message| {
            message["role"] == "tool"
                || message["content"]
                    .as_str()
                    .is_some_and(|content| content.starts_with("Tool result ("))
        })
    })
}

/// Serve `first` until a tool result appears in the conversation, then `then`.
async fn script(server: &MockServer, first: ResponseTemplate, then: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |request: &Request| {
            if has_tool_result(request) {
                then.clone()
            } else {
                first.clone()
            }
        })
        .mount(server)
        .await;
}

async fn kernel_with(
    server: &MockServer,
    overrides: CapabilityOverrides,
    settings: ProviderToolSettings,
) -> (AgentKernelImpl, AgentHandle) {
    let kernel = AgentKernelImpl::new().unwrap();
    let provider: String = PROVIDER.into();
    // The same wiring `register_providers` performs from `[provider]`.
    kernel.connector.set_tool_settings(&provider, settings);
    kernel
        .connector
        .set_capability_overrides(&provider, overrides);
    kernel
        .register_provider(Arc::new(OpenAiCompatibleAdapter::new(
            format!("{}/v1", server.uri()),
            MODEL,
        )))
        .unwrap();
    let agent = kernel
        .create_agent_full(AgentConfig {
            name: "router-fixture".into(),
            task: "owned file".into(),
            llm_provider: provider,
            permission_profile: "full-access".into(),
            priority: Priority::default(),
            sandbox_config: None,
        })
        .await
        .unwrap();
    (kernel, agent)
}

async fn chat_bodies(server: &MockServer) -> Vec<Value> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == "/v1/chat/completions")
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

fn proof_path(kernel: &AgentKernelImpl, agent: &AgentHandle) -> std::path::PathBuf {
    let sandbox = kernel
        .sandbox_manager
        .get_sandbox_for_agent(agent.id)
        .unwrap();
    kernel
        .sandbox_manager
        .resolve_file_path(sandbox, std::path::Path::new("proof.txt"))
        .unwrap()
}

fn write_call() -> Value {
    json!({"tool": "write_file", "arguments": {"path": "proof.txt", "content": "owned proof"}})
}

/// A tool call in the flat envelope of the JSON-schema tier.
fn envelope_call(arguments: Value) -> Value {
    json!({"action": "tool", "tool": "write_file", "arguments": arguments, "final": null})
}

fn envelope_final(answer: &str) -> Value {
    json!({"action": "final", "tool": null, "arguments": null, "final": answer})
}

/// The `type` the request's envelope gives `arguments`: `object` (open
/// dialect) or `string` (strict dialect).
fn arguments_type(request: &Request) -> String {
    let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
    body["response_format"]["json_schema"]["schema"]["properties"]["arguments"]["anyOf"][0]["type"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn actions(kernel: &AgentKernelImpl, agent: &AgentHandle, action_type: &str) -> Vec<Value> {
    kernel
        .observability
        .get_activity_log(agent.id, None)
        .iter()
        .filter(|record| record.action_type == action_type)
        .map(|record| serde_json::from_str(&record.description).unwrap())
        .collect()
}

#[tokio::test]
async fn json_schema_tier_round_trips_one_tool_call_through_the_gate() {
    let server = MockServer::start().await;
    script(
        &server,
        text(&envelope_call(json!({"path": "proof.txt", "content": "owned proof"})).to_string()),
        text(&envelope_final("finished").to_string()),
    )
    .await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides {
            tool_calls: Some(false),
            json_schema_output: Some(true),
            ..Default::default()
        },
        ProviderToolSettings::default(),
    )
    .await;
    assert_eq!(
        kernel.connector.tool_tier(&PROVIDER.to_string()),
        Some(ToolCallTier::JsonSchema)
    );

    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "finished");
    assert_eq!(output.tool_calls_made, 1);
    assert_eq!(output.usage.json_schema_tool_requests, 2);
    assert_eq!(output.usage.native_tool_requests, 0);
    assert_eq!(output.usage.prompt_tool_requests, 0);
    assert_eq!(output.usage.degraded_requests, 2);
    // The call arrived as a structured call, not through plaintext recovery.
    assert_eq!(output.usage.shim_recovered_tool_calls, 0);
    assert_eq!(
        std::fs::read_to_string(proof_path(&kernel, &agent)).unwrap(),
        "owned proof"
    );

    let bodies = chat_bodies(&server).await;
    assert_eq!(bodies.len(), 2);
    for body in &bodies {
        assert!(body.get("tools").is_none(), "no native definitions");
        assert_eq!(body["response_format"]["type"], "json_schema");
        // One flat object: no top-level branches, every field required.
        let schema = &body["response_format"]["json_schema"]["schema"];
        assert!(schema.get("anyOf").is_none(), "{schema}");
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["required"],
            json!(["action", "tool", "arguments", "final"])
        );
        assert!(schema["properties"]["tool"]["anyOf"][0]["enum"]
            .as_array()
            .unwrap()
            .contains(&json!("write_file")));
        assert_eq!(
            schema["properties"]["arguments"]["anyOf"][0]["type"],
            "object"
        );
        assert!(body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("Every reply must be a single JSON object"));
    }
    // The model has no tool roles: the earlier call and its result are text.
    let second = bodies[1]["messages"].as_array().unwrap();
    assert!(second.iter().all(|message| message["role"] != "tool"));
    assert!(second
        .iter()
        .all(|message| message.get("tool_calls").is_none()));
    assert!(second.iter().any(|message| message["role"] == "assistant"
        && message["content"]
            .as_str()
            .unwrap()
            .contains("\"tool\":\"write_file\"")));

    let degraded = actions(&kernel, &agent, "provider_tool_degradation");
    assert_eq!(degraded.len(), 1);
    assert_eq!(degraded[0]["tier"], "json-schema");
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn json_schema_tier_does_not_bypass_a_read_only_profile() {
    let server = MockServer::start().await;
    script(
        &server,
        text(&write_call().to_string()),
        text("{\"final\":\"could not write\"}"),
    )
    .await;
    let kernel = AgentKernelImpl::new().unwrap();
    let provider: String = PROVIDER.into();
    kernel.connector.set_capability_overrides(
        &provider,
        CapabilityOverrides {
            tool_calls: Some(false),
            json_schema_output: Some(true),
            ..Default::default()
        },
    );
    kernel
        .register_provider(Arc::new(OpenAiCompatibleAdapter::new(
            format!("{}/v1", server.uri()),
            MODEL,
        )))
        .unwrap();
    let agent = kernel
        .create_agent_full(AgentConfig {
            name: "router-readonly".into(),
            task: "owned file".into(),
            llm_provider: provider,
            permission_profile: "read-only".into(),
            priority: Priority::default(),
            sandbox_config: None,
        })
        .await
        .unwrap();
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "could not write");
    assert!(!proof_path(&kernel, &agent).exists());
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn prompt_tier_still_recovers_plaintext_calls() {
    let server = MockServer::start().await;
    script(
        &server,
        text(&format!("I will write it.\n```json\n{}\n```", write_call())),
        text("finished"),
    )
    .await;
    // Forced by configuration on an endpoint that advertises native tools.
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides::default(),
        ProviderToolSettings {
            tool_mode: ToolMode::Prompt,
            ..Default::default()
        },
    )
    .await;
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "finished");
    assert_eq!(output.tool_calls_made, 1);
    assert_eq!(output.usage.prompt_tool_requests, 2);
    assert_eq!(output.usage.json_schema_tool_requests, 0);
    assert_eq!(output.usage.shim_recovered_tool_calls, 1);
    assert_eq!(
        std::fs::read_to_string(proof_path(&kernel, &agent)).unwrap(),
        "owned proof"
    );
    for body in chat_bodies(&server).await {
        assert!(body.get("tools").is_none());
        assert!(body.get("response_format").is_none());
        assert!(body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("Available tools:"));
    }
    assert_eq!(
        actions(&kernel, &agent, "provider_tool_degradation")[0]["tier"],
        "prompt"
    );
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn native_tier_is_counted_and_not_reported_as_degraded() {
    let server = MockServer::start().await;
    script(
        &server,
        completion(json!({"role": "assistant", "content": null, "tool_calls": [{
            "id": "call_1", "type": "function",
            "function": {"name": "write_file", "arguments": write_call()["arguments"].to_string()}
        }]})),
        text("finished"),
    )
    .await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides::default(),
        ProviderToolSettings::default(),
    )
    .await;
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "finished");
    assert_eq!(output.tool_calls_made, 1);
    assert_eq!(output.usage.native_tool_requests, 2);
    assert_eq!(output.usage.degraded_requests, 0);
    assert_eq!(output.usage.prompt_tool_requests, 0);
    assert!(actions(&kernel, &agent, "provider_tool_degradation").is_empty());
    let bodies = chat_bodies(&server).await;
    assert!(bodies[0]["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty()));
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn a_call_inside_a_thinking_block_is_never_executed_and_thinking_is_hidden() {
    let server = MockServer::start().await;
    script(
        &server,
        text(&format!(
            "<think>I could write the file: {}</think>\nNothing needs writing.",
            write_call()
        )),
        text("unreachable"),
    )
    .await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides {
            tool_calls: Some(false),
            ..Default::default()
        },
        ProviderToolSettings::default(),
    )
    .await;
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "Nothing needs writing.");
    assert_eq!(output.tool_calls_made, 0);
    assert_eq!(output.usage.shim_recovered_tool_calls, 0);
    assert!(!proof_path(&kernel, &agent).exists());
    assert_eq!(chat_bodies(&server).await.len(), 1);
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn a_call_after_a_thinking_block_is_executed() {
    let server = MockServer::start().await;
    script(
        &server,
        text(&format!(
            "<think>Not {{\"tool\":\"create_directory\",\"arguments\":{{\"path\":\"wrong\"}}}}, \
             write the file instead.</think>\n{}",
            write_call()
        )),
        text("<think>done</think>finished"),
    )
    .await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides {
            tool_calls: Some(false),
            ..Default::default()
        },
        ProviderToolSettings::default(),
    )
    .await;
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "finished");
    assert_eq!(output.tool_calls_made, 1);
    assert_eq!(
        std::fs::read_to_string(proof_path(&kernel, &agent)).unwrap(),
        "owned proof"
    );
    kernel.stop_agent(agent.id).await.unwrap();
}

async fn models(server: &MockServer, max_model_len: u32) {
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "data": [{"id": MODEL, "object": "model", "max_model_len": max_model_len}]
        })))
        .mount(server)
        .await;
}

#[tokio::test]
async fn context_budget_is_clamped_to_a_discovered_window_and_audited() {
    let server = MockServer::start().await;
    models(&server, 16_384).await;
    script(&server, text("hello"), text("hello")).await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides::default(),
        ProviderToolSettings::default(),
    )
    .await;
    let output = kernel.send_message(agent.id, "hi").await.unwrap();
    assert_eq!(output.content, "hello");

    let clamped = actions(&kernel, &agent, "context_budget_clamped");
    assert_eq!(clamped.len(), 1);
    assert_eq!(clamped[0]["model_id"], MODEL);
    assert_eq!(clamped[0]["context_window"], 16_384);
    assert_eq!(clamped[0]["configured_budget"], 65_536);
    // The default 4096-token completion allowance is kept free, and the
    // rest is converted to the byte budget at three bytes per token.
    assert_eq!(clamped[0]["prompt_tokens"], 16_384 - 4_096);
    assert_eq!(clamped[0]["bytes_per_token"], 3);
    assert_eq!(clamped[0]["budget"], (16_384 - 4_096) * 3);
    assert_eq!(clamped[0]["source"], "discovered");
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn a_window_larger_than_the_budget_and_an_unknown_window_leave_it_alone() {
    for listing in [Some(262_144), None] {
        let server = MockServer::start().await;
        if let Some(window) = listing {
            models(&server, window).await;
        }
        script(&server, text("hello"), text("hello")).await;
        let (kernel, agent) = kernel_with(
            &server,
            CapabilityOverrides::default(),
            ProviderToolSettings::default(),
        )
        .await;
        kernel.send_message(agent.id, "hi").await.unwrap();
        assert!(actions(&kernel, &agent, "context_budget_clamped").is_empty());
        kernel.stop_agent(agent.id).await.unwrap();
    }
}

#[tokio::test]
async fn a_configured_window_wins_over_the_discovered_one_when_clamping() {
    let server = MockServer::start().await;
    models(&server, 262_144).await;
    script(&server, text("hello"), text("hello")).await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides {
            context_window: Some(40_000),
            ..Default::default()
        },
        // One byte per token: the strict setting that can never overrun.
        ProviderToolSettings {
            context_bytes_per_token: 1,
            ..Default::default()
        },
    )
    .await;
    kernel.send_message(agent.id, "hi").await.unwrap();
    let clamped = actions(&kernel, &agent, "context_budget_clamped");
    assert_eq!(clamped[0]["context_window"], 40_000);
    assert_eq!(clamped[0]["bytes_per_token"], 1);
    assert_eq!(clamped[0]["budget"], 40_000 - 4_096);
    assert_eq!(clamped[0]["source"], "configured");
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn a_window_too_small_for_the_tools_fails_closed_before_any_provider_call() {
    let server = MockServer::start().await;
    models(&server, 512).await;
    script(&server, text("hello"), text("hello")).await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides::default(),
        ProviderToolSettings::default(),
    )
    .await;
    let error = kernel.send_message(agent.id, "hi").await.unwrap_err();
    assert!(error.to_string().contains("context pressure"), "{error}");
    assert!(chat_bodies(&server).await.is_empty());
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn more_tools_than_the_limit_keeps_the_core_set_and_names_the_rest() {
    let server = MockServer::start().await;
    script(&server, text("hello"), text("hello")).await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides::default(),
        ProviderToolSettings {
            max_offered_tools: 3,
            core_tools: vec!["write_file".into(), "read_file".into()],
            ..Default::default()
        },
    )
    .await;
    kernel.send_message(agent.id, "hi").await.unwrap();
    let body = &chat_bodies(&server).await[0];
    let offered: Vec<&str> = body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["function"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(offered.len(), 3);
    assert!(offered.contains(&"write_file"));
    assert!(offered.contains(&"read_file"));
    let note = body["messages"][0]["content"].as_str().unwrap();
    assert_eq!(body["messages"][0]["role"], "system");
    assert!(note.starts_with("More tools are available"), "{note}");
    // Every tool is either offered with its schema or named in the note.
    assert!(!offered
        .iter()
        .any(|name| note.contains(&format!(" {name},"))));
    assert!(note.contains("list_directory") || offered.contains(&"list_directory"));
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn a_tool_named_only_in_the_note_can_still_be_called_through_the_gate() {
    let server = MockServer::start().await;
    // The model asks, in plain text, for a tool whose schema was not offered.
    script(&server, text(&write_call().to_string()), text("finished")).await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides::default(),
        ProviderToolSettings {
            max_offered_tools: 1,
            core_tools: vec!["read_file".into()],
            ..Default::default()
        },
    )
    .await;
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "finished");
    assert_eq!(output.tool_calls_made, 1);
    assert_eq!(
        std::fs::read_to_string(proof_path(&kernel, &agent)).unwrap(),
        "owned proof"
    );
    let body = &chat_bodies(&server).await[0];
    assert_eq!(body["tools"].as_array().unwrap().len(), 1);
    assert_eq!(body["tools"][0]["function"]["name"], "read_file");
    kernel.stop_agent(agent.id).await.unwrap();
}

#[tokio::test]
async fn discovery_failure_does_not_stop_an_agent_from_running() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    script(&server, text("hello"), text("hello")).await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides::default(),
        ProviderToolSettings::default(),
    )
    .await;
    assert_eq!(
        kernel.send_message(agent.id, "hi").await.unwrap().content,
        "hello"
    );
    let info = kernel
        .connector
        .model_info(&PROVIDER.to_string(), MODEL)
        .await
        .unwrap();
    assert_eq!(info.source, ModelSource::Default);
    assert_eq!(info.context_window, None);
    kernel.stop_agent(agent.id).await.unwrap();
}

fn schema_tier() -> CapabilityOverrides {
    CapabilityOverrides {
        tool_calls: Some(false),
        json_schema_output: Some(true),
        ..Default::default()
    }
}

const BOUNDED_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "required": ["title", "steps"],
  "properties": {
    "title": {"type": "string", "minLength": 1},
    "steps": {"type": "array", "minItems": 1, "items": {"type": "string"}}
  }
}"#;

async fn shaped(
    kernel: &AgentKernelImpl,
    agent: &AgentHandle,
    request: &str,
) -> Result<kernel::execution::AgentOutput, kernel::KernelError> {
    let (events, _keep) = tokio::sync::mpsc::channel(64);
    let shape = kernel::execution::TurnShape {
        tools: Some(Vec::new()),
        structured: Some(StructuredOutput::from_ordered_text("plan", BOUNDED_SCHEMA).unwrap()),
    };
    kernel
        .send_message_shaped(agent.id, "plan it", request, shape, events)
        .await
}

fn sent_schema(body: &Value) -> &Value {
    &body["response_format"]["json_schema"]["schema"]
}

#[tokio::test]
async fn a_server_that_refuses_schema_bounds_is_asked_once_more_without_them() {
    let server = MockServer::start().await;
    // Some constrained decoders reject length and count keywords outright.
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(|request: &Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
            if sent_schema(&body).to_string().contains("minItems") {
                ResponseTemplate::new(400).set_body_json(json!({
                    "error": {"message": "minItems is not supported in a response schema"}
                }))
            } else {
                text(r#"{"title":"t","steps":["one"]}"#)
            }
        })
        .mount(&server)
        .await;
    let (kernel, agent) =
        kernel_with(&server, schema_tier(), ProviderToolSettings::default()).await;

    let output = shaped(&kernel, &agent, "first").await.unwrap();
    assert_eq!(output.content, r#"{"title":"t","steps":["one"]}"#);
    let bodies = chat_bodies(&server).await;
    assert_eq!(bodies.len(), 2, "one refusal, one retry");
    assert_eq!(
        sent_schema(&bodies[0])["properties"]["steps"]["minItems"],
        1
    );
    let relaxed = sent_schema(&bodies[1]);
    assert!(relaxed["properties"]["steps"].get("minItems").is_none());
    assert!(relaxed["properties"]["title"].get("minLength").is_none());
    // Only the bounds went: shape, order and strictness are what was asked.
    assert_eq!(relaxed["required"], json!(["title", "steps"]));
    assert_eq!(relaxed["additionalProperties"], false);
    assert_eq!(bodies[1]["response_format"]["json_schema"]["strict"], true);

    // The refusal is remembered for the session: no second refused request.
    shaped(&kernel, &agent, "second").await.unwrap();
    let bodies = chat_bodies(&server).await;
    assert_eq!(bodies.len(), 3);
    assert!(!sent_schema(&bodies[2]).to_string().contains("minItems"));
}

#[tokio::test]
async fn a_schema_is_sent_in_its_declared_order_through_the_kernel() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(text(r#"{"title":"t","steps":["one"]}"#))
        .mount(&server)
        .await;
    let (kernel, agent) =
        kernel_with(&server, schema_tier(), ProviderToolSettings::default()).await;
    shaped(&kernel, &agent, "first").await.unwrap();
    let requests = server.received_requests().await.unwrap();
    let request = requests
        .iter()
        .find(|request| request.url.path() == "/v1/chat/completions")
        .unwrap();
    let raw = String::from_utf8(request.body.clone()).unwrap();
    // `title` is declared before `steps`; an alphabetical map would flip them.
    let title = raw.find("\"title\":{").expect("title property");
    let steps = raw.find("\"steps\":{").expect("steps property");
    assert!(title < steps, "{raw}");
}

#[tokio::test]
async fn a_reply_that_hit_the_output_limit_is_reported_as_truncated() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "message": {"role": "assistant", "content": "{\"title\":\"t\",\"steps\":[\"on"},
                "finish_reason": "length"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        })))
        .mount(&server)
        .await;
    let (kernel, agent) =
        kernel_with(&server, schema_tier(), ProviderToolSettings::default()).await;
    let output = shaped(&kernel, &agent, "first").await.unwrap();
    assert!(output.truncated);
}

#[tokio::test]
async fn the_offered_tool_names_are_what_the_model_is_sent() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(text("done"))
        .mount(&server)
        .await;
    let (kernel, agent) = kernel_with(
        &server,
        CapabilityOverrides {
            tool_calls: Some(true),
            ..Default::default()
        },
        ProviderToolSettings::default(),
    )
    .await;
    let offered = kernel.agent_offered_tool_names(agent.id).await.unwrap();
    assert!(offered.contains(&"read_file".to_string()), "{offered:?}");
    // Registered, but nothing drives a browser here, so never offered.
    assert!(
        !offered.iter().any(|tool| tool.starts_with("browser_")),
        "{offered:?}"
    );
    assert!(kernel.tool_registry.has_tool("browser_navigate"));

    kernel.send_message(agent.id, "hello").await.unwrap();
    let body = &chat_bodies(&server).await[0];
    let mut sent: Vec<String> = body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["function"]["name"].as_str().unwrap().to_string())
        .collect();
    let mut offered = offered;
    sent.sort();
    offered.sort();
    assert_eq!(sent, offered);
}

#[tokio::test]
async fn an_agent_system_prompt_can_be_set_for_its_role() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(text("done"))
        .mount(&server)
        .await;
    let (kernel, agent) =
        kernel_with(&server, schema_tier(), ProviderToolSettings::default()).await;
    kernel
        .set_agent_system_prompt(agent.id, "You coordinate a working session.")
        .await
        .unwrap();
    kernel.send_message(agent.id, "hello").await.unwrap();
    let body = &chat_bodies(&server).await[0];
    let system: Vec<&str> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] == "system")
        .filter_map(|message| message["content"].as_str())
        .collect();
    let system = system.join("\n");
    assert!(
        system.contains("You coordinate a working session."),
        "{system}"
    );
    assert!(!system.contains("You are a helpful AI assistant"));
}

/// A reply slower than the turn watchdog's 30 s bound. Before the executor
/// reported a provider wait as activity, the watchdog killed the agent
/// mid-call and its next turn failed with "Invalid state transition from
/// Stopped to Running" (seen on a live run with a slow hosted model).
#[tokio::test]
async fn a_provider_reply_slower_than_the_watchdog_bound_does_not_kill_the_agent() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            text(r#"{"title":"t","steps":["one"]}"#).set_delay(std::time::Duration::from_secs(33)),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(text(r#"{"title":"u","steps":["two"]}"#))
        .mount(&server)
        .await;
    let (kernel, agent) =
        kernel_with(&server, schema_tier(), ProviderToolSettings::default()).await;
    let kernel = Arc::new(kernel);
    let runtime = kernel.start_runtime();

    let slow = shaped(&kernel, &agent, "slow").await.unwrap();
    assert_eq!(slow.content, r#"{"title":"t","steps":["one"]}"#);
    assert_ne!(
        kernel.get_agent_status(agent.id).unwrap(),
        kernel::AgentState::Stopped
    );
    let next = shaped(&kernel, &agent, "next").await.unwrap();
    assert_eq!(next.content, r#"{"title":"u","steps":["two"]}"#);
    runtime.stop();
}

/// An endpoint that silently closes the open `arguments` object (the model
/// can only send `{}`) is switched to the strict dialect, where the
/// arguments travel as a JSON string, and stays on it.
#[tokio::test]
async fn json_schema_tier_switches_to_string_arguments_when_objects_come_back_closed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |request: &Request| {
            if has_tool_result(request) {
                return text(&envelope_final("finished").to_string());
            }
            match arguments_type(request).as_str() {
                "object" => text(&envelope_call(json!({})).to_string()),
                _ => text(
                    &envelope_call(json!(
                        json!({"path": "proof.txt", "content": "owned proof"}).to_string()
                    ))
                    .to_string(),
                ),
            }
        })
        .mount(&server)
        .await;
    let (kernel, agent) =
        kernel_with(&server, schema_tier(), ProviderToolSettings::default()).await;
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "finished");
    assert_eq!(output.tool_calls_made, 1);
    assert_eq!(output.usage.malformed_tool_calls, 0);
    assert_eq!(
        std::fs::read_to_string(proof_path(&kernel, &agent)).unwrap(),
        "owned proof"
    );
    let requests = server.received_requests().await.unwrap();
    let kinds: Vec<String> = requests
        .iter()
        .filter(|request| request.url.path() == "/v1/chat/completions")
        .map(arguments_type)
        .collect();
    assert_eq!(kinds, ["object", "string", "string"], "and it stays strict");
    let bodies = chat_bodies(&server).await;
    assert!(bodies[1]["messages"][0]["content"]
        .as_str()
        .unwrap()
        .contains("encoded as a JSON string"));
    kernel.stop_agent(agent.id).await.unwrap();
}

/// Arguments that do not fit the chosen tool are not executed: the model is
/// told what is wrong through the malformed-call recovery and tries again.
#[tokio::test]
async fn json_schema_tier_checks_arguments_against_the_tools_schema() {
    let server = MockServer::start().await;
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(move |request: &Request| {
            let body = String::from_utf8_lossy(&request.body).to_string();
            let round = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match round {
                0 => text(&envelope_call(json!({"path": "proof.txt"})).to_string()),
                1 => {
                    assert!(body.contains("missing required argument"), "{body}");
                    text(
                        &envelope_call(json!({"path": "proof.txt", "content": "owned proof"}))
                            .to_string(),
                    )
                }
                _ => text(&envelope_final("finished").to_string()),
            }
        })
        .mount(&server)
        .await;
    let (kernel, agent) =
        kernel_with(&server, schema_tier(), ProviderToolSettings::default()).await;
    let output = kernel
        .send_message(agent.id, "write owned proof")
        .await
        .unwrap();
    assert_eq!(output.content, "finished");
    assert_eq!(output.usage.malformed_tool_calls, 1);
    assert_eq!(output.tool_calls_made, 1);
    assert_eq!(
        std::fs::read_to_string(proof_path(&kernel, &agent)).unwrap(),
        "owned proof"
    );
    kernel.stop_agent(agent.id).await.unwrap();
}
