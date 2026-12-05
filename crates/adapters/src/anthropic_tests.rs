//! Integration tests for Anthropic adapter with tool use using wiremock.

#[cfg(test)]
mod tests {
    use crate::anthropic::AnthropicAdapter;
    use kernel::connector::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn anthropic_tool_use_response() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content": [
                    {"type": "text", "text": "I'll read that file for you."},
                    {"type": "tool_use", "id": "toolu_01", "name": "read_file", "input": {"path": "/tmp/test.txt"}}
                ],
                "stop_reason": "tool_use",
                "usage": {"input_tokens": 30, "output_tokens": 20, "cache_read_input_tokens": 9}
            })))
            .mount(&mock_server)
            .await;

        let adapter =
            AnthropicAdapter::new("test-key".to_string()).with_base_url(mock_server.uri());
        let session = adapter.create_session().await.unwrap();

        let tools = vec![ToolDefinition {
            name: "read_file".into(),
            description: "Read a file".into(),
            parameters: serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        }];

        let resp = session
            .send_with_tools(vec![StandardMessage::user("Read /tmp/test.txt")], &tools)
            .await
            .unwrap();

        assert_eq!(resp.tool_calls.len(), 1);
        assert_eq!(resp.tool_calls[0].id, "toolu_01");
        assert_eq!(resp.tool_calls[0].name, "read_file");
        assert_eq!(resp.tool_calls[0].arguments["path"], "/tmp/test.txt");
        // Anthropic's `input_tokens` excludes cache reads: the prompt total
        // is the sum, with the read recorded as part of it.
        assert_eq!(resp.tokens_used, 59);
        assert_eq!(resp.usage, LlmUsage::reported(39, 20, 9));
    }

    #[tokio::test]
    async fn anthropic_plain_text_response() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content": [{"type": "text", "text": "Hello! How can I help?"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 8}
            })))
            .mount(&mock_server)
            .await;

        let adapter =
            AnthropicAdapter::new("test-key".to_string()).with_base_url(mock_server.uri());
        let session = adapter.create_session().await.unwrap();

        let resp = session
            .send(vec![StandardMessage::user("Hi")])
            .await
            .unwrap();
        assert_eq!(resp.content, "Hello! How can I help?");
        assert!(resp.tool_calls.is_empty());
    }

    fn read_file_tool() -> ToolDefinition {
        ToolDefinition {
            name: "read_file".into(),
            description: "Read a file".into(),
            parameters: serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
        }
    }

    #[tokio::test]
    async fn cache_breakpoints_and_effort_are_sent_when_resolved_and_cache_usage_is_read() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "usage": {
                    "input_tokens": 10,
                    "cache_read_input_tokens": 3000,
                    "cache_creation_input_tokens": 200,
                    "output_tokens": 5
                }
            })))
            .mount(&server)
            .await;
        let adapter = AnthropicAdapter::new("k".into()).with_base_url(server.uri());
        let capabilities = adapter.capabilities();
        assert!(capabilities.prompt_caching);
        assert_eq!(
            capabilities.reasoning_effort,
            ReasoningEffortParameter::Native
        );
        let options = LlmRequestOptions {
            reasoning_effort: Some(ReasoningEffort::Low),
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
                &[read_file_tool()],
                options,
            )
            .await
            .unwrap();
        let body: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        let ephemeral = serde_json::json!({"type": "ephemeral"});
        assert_eq!(body["tools"][0]["cache_control"], ephemeral);
        assert_eq!(body["system"][0]["cache_control"], ephemeral);
        let messages = body["messages"].as_array().unwrap();
        assert_eq!(messages[2]["content"][0]["text"], "second");
        assert_eq!(messages[2]["content"][0]["cache_control"], ephemeral);
        assert_eq!(
            messages[0]["content"], "first",
            "only the final turn is marked"
        );
        assert_eq!(body["output_config"]["effort"], "low");

        assert_eq!(response.usage.input_tokens, 3210);
        assert_eq!(response.usage.cached_tokens, 3000);
        assert_eq!(response.usage.cache_write_tokens, 200);
        assert_eq!(response.usage.output_tokens, 5);
    }

    #[tokio::test]
    async fn nothing_is_marked_or_set_when_the_options_do_not_ask() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 5}
            })))
            .mount(&server)
            .await;
        let adapter = AnthropicAdapter::new("k".into()).with_base_url(server.uri());
        // An operator who says the model takes no effort setting: the
        // connector drops the effort before the adapter sees it.
        let mut capabilities = adapter.capabilities();
        capabilities.reasoning_effort = ReasoningEffortParameter::None;
        capabilities.prompt_caching = false;
        let options = LlmRequestOptions {
            reasoning_effort: Some(ReasoningEffort::High),
            prompt_cache: true,
            ..Default::default()
        }
        .resolved_for(&capabilities);
        assert_eq!(options.reasoning_effort, None);
        assert!(!options.prompt_cache);
        let session = adapter.create_session().await.unwrap();
        session
            .send_with_options(
                vec![StandardMessage::system("s"), StandardMessage::user("u")],
                &[read_file_tool()],
                options,
            )
            .await
            .unwrap();
        let text =
            String::from_utf8(server.received_requests().await.unwrap()[0].body.clone()).unwrap();
        assert!(!text.contains("cache_control"), "{text}");
        assert!(!text.contains("output_config"), "{text}");
    }
}
