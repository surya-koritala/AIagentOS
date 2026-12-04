//! Local LLM adapter (Ollama/llama.cpp) via HTTP.

use kernel::connector::*;
use kernel::{ConnectorError, ProviderId};

#[path = "ollama_stream.rs"]
mod protocol;

pub struct LocalLlmAdapter {
    id: ProviderId,
    client: reqwest::Client,
    base_url: String,
    model: String,
    overrides: CapabilityOverrides,
}

impl LocalLlmAdapter {
    pub fn new(base_url: String, model: String) -> Self {
        Self {
            id: "local".to_string(),
            client: reqwest::Client::new(),
            base_url,
            model,
            overrides: CapabilityOverrides::default(),
        }
    }

    /// Operator capability values for the configured model. A configured
    /// `context_window` is also sent to Ollama as `num_ctx` on every request,
    /// so the runner loads the model with that context instead of its
    /// (smaller) default.
    pub fn with_overrides(mut self, overrides: CapabilityOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    fn defaults(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            native_streaming: true,
            prompt_cancellation: true,
            tool_calls: true,
            parallel_tool_calls: true,
            model_discovery: true,
            // `/api/chat` constrains a reply to the JSON schema in `format`.
            json_schema_output: true,
            api_family: "ollama-v1".into(),
            ..Default::default()
        }
    }

    fn effective(&self, mut info: ModelInfo) -> ModelInfo {
        if info.id == self.model {
            self.overrides.apply(&mut info);
        }
        info
    }

    async fn get_json(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<serde_json::Value, ConnectorError> {
        let response = request
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
            .map_err(|error| crate::transport_error(&self.id, error))?;
        if !response.status().is_success() {
            return Err(crate::provider_http_error(&self.id, response).await);
        }
        crate::openai_chat::read_json(response).await
    }

    /// `/api/show` for one model; a model that cannot be shown is still
    /// listed with the adapter's defaults.
    async fn show(&self, model: &str) -> ModelInfo {
        let request = self
            .client
            .post(format!("{}/api/show", self.base_url))
            .json(&serde_json::json!({"model": model}));
        match self.get_json(request).await {
            Ok(body) => crate::model_discovery::parse_ollama_show(model, &body)
                .into_model_info(&self.defaults()),
            Err(_) => ModelInfo::new(model, self.defaults(), ModelSource::Default),
        }
    }
}

/// Most models described with `/api/show` in one listing; the rest are
/// listed by name with default capabilities.
const MAX_SHOWN_MODELS: usize = 32;

struct LocalSession {
    attempts: std::sync::atomic::AtomicU32,
    provider_id: ProviderId,
    client: reqwest::Client,
    base_url: String,
    model: String,
    /// Context length requested from the runner on every call, when set.
    num_ctx: Option<u32>,
}

impl LocalSession {
    fn body(
        &self,
        messages: &[StandardMessage],
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        stream: bool,
    ) -> serde_json::Value {
        let model = self.model.as_str();
        // Assistant tool-call turns and tool results must survive the round
        // trip, or a multi-step tool conversation loses its own history.
        let msgs: Vec<serde_json::Value> = messages
            .iter()
            .map(|m| {
                let mut obj = serde_json::json!({"role": m.role, "content": m.content});
                if let Some(ref calls) = m.tool_calls {
                    obj["tool_calls"] = serde_json::json!(calls
                        .iter()
                        .map(|call| serde_json::json!({
                            "function": {"name": call.name, "arguments": call.arguments}
                        }))
                        .collect::<Vec<_>>());
                }
                obj
            })
            .collect();
        let mut body = serde_json::json!({
            "model": model,
            "messages": msgs,
            "stream": stream,
        });
        let mut runner_options = serde_json::Map::new();
        if let Some(max_output_tokens) = options.max_output_tokens {
            runner_options.insert("num_predict".into(), max_output_tokens.into());
        }
        if let Some(num_ctx) = self.num_ctx {
            runner_options.insert("num_ctx".into(), num_ctx.into());
        }
        if !runner_options.is_empty() {
            body["options"] = serde_json::Value::Object(runner_options);
        }
        if !tools.is_empty() {
            body["tools"] = serde_json::json!(tools
                .iter()
                .map(|tool| serde_json::json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.parameters,
                    }
                }))
                .collect::<Vec<_>>());
        }

        body
    }

    async fn post_with_template_fallback(
        &self,
        body: &serde_json::Value,
        has_tools: bool,
    ) -> Result<reqwest::Response, ConnectorError> {
        let resp = self.post_chat(body).await?;

        // Ollama rejects `tools` for a model whose template lacks tool support,
        // and the executor sends the agent's whole tool set on every turn — so
        // without this fallback such a model would fail every turn, not just
        // tool-using ones. Retry once without tools and let the existing
        // plaintext recovery in the executor handle any tool intent the model
        // emits as text.
        let response = if resp.status() == reqwest::StatusCode::BAD_REQUEST && has_tools {
            let detail = crate::bounded_response_body(resp).await;
            if detail.contains("does not support tools") {
                tracing::warn!(
                    provider = %self.provider_id,
                    model = %self.model,
                    "model has no tool template; retrying without tool definitions"
                );
                let mut untooled = (*body).clone();
                if let Some(object) = untooled.as_object_mut() {
                    object.remove("tools");
                }
                self.post_chat(&untooled).await?
            } else {
                return Err(crate::http_status_error(
                    &self.provider_id,
                    reqwest::StatusCode::BAD_REQUEST,
                    Some(&detail),
                    None,
                    None,
                ));
            }
        } else {
            resp
        };

        Ok(response)
    }

    /// Non-streaming `/api/chat` call and reply decoding.
    async fn complete(
        &self,
        body: serde_json::Value,
        has_tools: bool,
    ) -> Result<LlmResponse, ConnectorError> {
        let resp = self.post_with_template_fallback(&body, has_tools).await?;
        self.decode(resp).await
    }

    /// Decode a non-streaming `/api/chat` reply.
    async fn decode(&self, resp: reqwest::Response) -> Result<LlmResponse, ConnectorError> {
        if !resp.status().is_success() {
            return Err(crate::provider_http_error(&self.provider_id, resp).await);
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| ConnectorError::ProtocolError(e.to_string()))?;
        let content = json["message"]["content"]
            .as_str()
            .unwrap_or("")
            .to_string();
        // `/api/chat` returns arguments as a JSON object; accept an
        // OpenAI-shaped JSON string too so an Ollama-compatible gateway works.
        let tool_calls = json["message"]["tool_calls"]
            .as_array()
            .map(|calls| {
                calls
                    .iter()
                    .filter_map(|call| {
                        let name = call["function"]["name"].as_str()?;
                        let id = call["id"]
                            .as_str()
                            .filter(|id| !id.is_empty())
                            .map(str::to_string)
                            .unwrap_or_else(crate::openai_chat::synthesized_call_id);
                        Some(match &call["function"]["arguments"] {
                            serde_json::Value::String(text) => {
                                ToolCall::from_raw_arguments(id, name, text)
                            }
                            serde_json::Value::Null => {
                                ToolCall::new(id, name, serde_json::json!({}))
                            }
                            arguments @ serde_json::Value::Object(_) => {
                                ToolCall::new(id, name, arguments.clone())
                            }
                            other => ToolCall::malformed(
                                id,
                                name,
                                &other.to_string(),
                                "arguments must be a JSON object",
                            ),
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let prompt_tokens = json["prompt_eval_count"].as_u64().unwrap_or(0);
        let output_tokens = json["eval_count"].as_u64().unwrap_or(0);

        Ok(LlmResponse {
            provider_metadata: None,
            content,
            finish_reason: Some("stop".to_string()),
            tokens_used: crate::saturating_usage_sum(prompt_tokens, output_tokens),
            usage: kernel::connector::LlmUsage::reported(
                crate::saturating_usage_u32(prompt_tokens),
                crate::saturating_usage_u32(output_tokens),
                0,
            ),
            tool_calls,
        })
    }

    async fn stream(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
        events: Option<ProviderEventSink>,
    ) -> Result<LlmResponse, ConnectorError> {
        self.attempts.store(0, std::sync::atomic::Ordering::Release);
        let send = async {
            let body = self.body(&messages, tools, options, true);
            let response = self
                .post_with_template_fallback(&body, !tools.is_empty())
                .await?;
            if !response.status().is_success() {
                return Err(crate::provider_http_error(&self.provider_id, response).await);
            }
            crate::streaming::read_ndjson(response, protocol::OllamaStream::default(), events).await
        };
        crate::streaming::controlled_provider_future(&self.provider_id, options, cancellation, send)
            .await
    }

    async fn post_chat<B: serde::Serialize + ?Sized>(
        &self,
        body: &B,
    ) -> Result<reqwest::Response, ConnectorError> {
        self.attempts
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.client
            .post(format!("{}/api/chat", self.base_url.trim_end_matches('/')))
            .json(body)
            .send()
            .await
            .map_err(|e| crate::transport_error(&self.provider_id, e))
    }
}

#[async_trait::async_trait]
impl LlmSession for LocalSession {
    async fn send(&self, messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError> {
        self.send_with_tools(messages, &[]).await
    }

    async fn send_with_tools(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        self.send_with_options(messages, tools, LlmRequestOptions::default())
            .await
    }

    async fn send_with_options(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
    ) -> Result<LlmResponse, ConnectorError> {
        self.attempts.store(0, std::sync::atomic::Ordering::Release);
        let body = self.body(&messages, tools, options, false);
        self.complete(body, !tools.is_empty()).await
    }

    async fn send_structured(
        &self,
        messages: Vec<StandardMessage>,
        output: &StructuredOutput,
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        self.attempts.store(0, std::sync::atomic::Ordering::Release);
        // `format` is the schema itself, sent in its declared property
        // order: the server's grammar emits properties in that order.
        #[derive(serde::Serialize)]
        struct WithFormat<'a> {
            #[serde(flatten)]
            base: serde_json::Value,
            format: kernel::connector::WireSchema<'a>,
        }
        let body = WithFormat {
            base: self.body(&messages, &[], options, false),
            format: output.wire_schema(),
        };
        crate::streaming::controlled_provider_future(
            &self.provider_id,
            options,
            cancellation,
            async {
                let resp = self.post_chat(&body).await?;
                self.decode(resp).await
            },
        )
        .await
    }

    async fn send_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        self.attempts.store(0, std::sync::atomic::Ordering::Release);
        crate::streaming::controlled_provider_future(
            &self.provider_id,
            options,
            cancellation,
            self.send_with_options(messages, tools, options),
        )
        .await
    }
    async fn send_streaming(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        self.send_streaming_with_options(messages, tools, LlmRequestOptions::default())
            .await
    }
    async fn send_streaming_with_options(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
    ) -> Result<LlmResponse, ConnectorError> {
        self.stream(
            messages,
            tools,
            options,
            &tokio_util::sync::CancellationToken::new(),
            None,
        )
        .await
    }
    async fn send_streaming_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        self.stream(messages, tools, options, cancellation, None)
            .await
    }
    async fn send_streaming_events_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
        events: ProviderEventSink,
    ) -> Result<LlmResponse, ConnectorError> {
        self.stream(messages, tools, options, cancellation, Some(events))
            .await
    }
    fn last_attempts(&self) -> Option<u32> {
        Some(self.attempts.load(std::sync::atomic::Ordering::Acquire))
    }
    fn max_provider_attempts(&self) -> u32 {
        2
    }

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }

    fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    fn model_id(&self) -> &str {
        &self.model
    }
}

#[async_trait::async_trait]
impl LlmProviderAdapter for LocalLlmAdapter {
    fn id(&self) -> &ProviderId {
        &self.id
    }
    fn name(&self) -> &str {
        "Local LLM (Ollama)"
    }
    fn provider_type(&self) -> ProviderType {
        ProviderType::Local
    }
    fn capabilities(&self) -> kernel::connector::ProviderCapabilities {
        self.effective(ModelInfo::new(
            self.model.clone(),
            self.defaults(),
            ModelSource::Default,
        ))
        .capabilities
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, ConnectorError> {
        let tags = self
            .get_json(self.client.get(format!("{}/api/tags", self.base_url)))
            .await?;
        let names = crate::model_discovery::parse_ollama_tags(&tags)?;
        let mut models = Vec::with_capacity(names.len() + 1);
        for (index, name) in names.iter().enumerate() {
            // The configured model is always described; others up to a bound.
            let info = if index < MAX_SHOWN_MODELS || *name == self.model {
                self.show(name).await
            } else {
                ModelInfo::new(name.clone(), self.defaults(), ModelSource::Default)
            };
            models.push(self.effective(info));
        }
        if !names.contains(&self.model) {
            models.push(self.effective(self.show(&self.model).await));
        }
        Ok(models)
    }

    async fn model_info(&self, model_id: &str) -> ModelInfo {
        self.effective(self.show(model_id).await)
    }

    fn max_provider_attempts(&self) -> u32 {
        2
    }

    async fn is_available(&self) -> bool {
        self.client
            .get(format!("{}/api/tags", self.base_url))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
        Ok(Box::new(LocalSession {
            attempts: std::sync::atomic::AtomicU32::new(0),
            provider_id: self.id.clone(),
            client: self.client.clone(),
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            num_ctx: self.overrides.context_window,
        }))
    }

    fn translate_to_provider(&self, msg: &StandardMessage) -> serde_json::Value {
        serde_json::json!({"role": msg.role, "content": msg.content})
    }

    fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
        Some(StandardMessage {
            attachments: Vec::new(),
            provider_metadata: None,
            role: value.get("role")?.as_str()?.to_string(),
            content: value.get("content")?.as_str().unwrap_or("").to_string(),
            tool_call_id: None,
            tool_calls: None,
        })
    }
}
