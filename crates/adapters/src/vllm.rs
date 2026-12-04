//! vLLM adapter (OpenAI-compatible chat completions).
//!
//! Targets a self-hosted vLLM OpenAI-compatible server. Bearer auth is optional:
//! pass an empty API key to skip the `Authorization` header.

use kernel::connector::*;
use kernel::{ConnectorError, ProviderId};

const DEFAULT_BASE_URL: &str = "http://localhost:8000/v1";
const DEFAULT_MODEL: &str = "meta-llama/Llama-3.1-8B-Instruct";

pub struct VllmAdapter {
    id: ProviderId,
    client: reqwest::Client,
    api_key: String,
    base_url: String,
    model: String,
}

impl VllmAdapter {
    pub fn new(api_key: String) -> Self {
        Self {
            id: "vllm".to_string(),
            client: reqwest::Client::new(),
            api_key,
            base_url: DEFAULT_BASE_URL.to_string(),
            model: DEFAULT_MODEL.to_string(),
        }
    }

    /// Register under `id` instead of `vllm`, so errors and receipts name
    /// the endpoint that is actually being called.
    pub fn with_id(mut self, id: impl Into<ProviderId>) -> Self {
        self.id = id.into();
        self
    }

    pub fn with_base_url(mut self, url: String) -> Self {
        self.base_url = url;
        self
    }

    pub fn with_model(mut self, model: String) -> Self {
        self.model = model;
        self
    }
}

struct VllmSession {
    provider_id: ProviderId,
    client: reqwest::Client,
    api_key: String,
    base_url: String,
    model: String,
}

impl VllmSession {
    fn streaming_request(
        &self,
        messages: &[StandardMessage],
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
    ) -> reqwest::RequestBuilder {
        let body =
            crate::streaming::openai_streaming_body(messages, tools, options, Some(&self.model));
        let request = self
            .client
            .post(format!(
                "{}/chat/completions",
                self.base_url.trim_end_matches('/')
            ))
            .json(&body);
        if self.api_key.is_empty() {
            request
        } else {
            request.bearer_auth(&self.api_key)
        }
    }
}

impl VllmSession {
    async fn complete<B: serde::Serialize>(&self, body: B) -> Result<LlmResponse, ConnectorError> {
        let mut req = self
            .client
            .post(format!("{}/chat/completions", self.base_url))
            .json(&body);
        if !self.api_key.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.api_key));
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                crate::openai_chat::response(resp, &self.provider_id).await
            }
            Ok(resp) => Err(crate::provider_http_error(&self.provider_id, resp).await),
            Err(e) => Err(crate::transport_error(&self.provider_id, e)),
        }
    }
}

#[async_trait::async_trait]
impl LlmSession for VllmSession {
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
        let body = crate::openai_chat::request(&messages, tools, options, Some(&self.model));
        self.complete(body).await
    }

    async fn send_structured(
        &self,
        messages: Vec<StandardMessage>,
        output: &StructuredOutput,
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        let body =
            crate::openai_chat::structured_request(&messages, output, options, Some(&self.model));
        crate::streaming::controlled_provider_future(
            &self.provider_id,
            options,
            cancellation,
            self.complete(body),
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
        let cancellation = tokio_util::sync::CancellationToken::new();
        self.send_streaming_controlled(messages, tools, options, &cancellation)
            .await
    }

    async fn send_streaming_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        crate::streaming::send_openai_stream_controlled(
            &self.provider_id,
            self.streaming_request(&messages, tools, options),
            options,
            cancellation,
            None,
        )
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
        crate::streaming::send_openai_stream_controlled(
            &self.provider_id,
            self.streaming_request(&messages, tools, options),
            options,
            cancellation,
            Some(events),
        )
        .await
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
impl LlmProviderAdapter for VllmAdapter {
    fn id(&self) -> &ProviderId {
        &self.id
    }
    fn name(&self) -> &str {
        "vLLM"
    }
    fn provider_type(&self) -> ProviderType {
        ProviderType::Local
    }
    fn sends_image_attachments(&self) -> bool {
        // The shared request builder turns attachments into image content.
        true
    }

    fn capabilities(&self) -> kernel::connector::ProviderCapabilities {
        kernel::connector::ProviderCapabilities {
            native_streaming: true,
            tool_calls: true,
            parallel_tool_calls: true,
            prompt_cancellation: true,
            model_discovery: true,
            // vLLM constrains replies to a `response_format` JSON schema.
            json_schema_output: true,
            api_family: "openai-compatible-v1".into(),
            ..Default::default()
        }
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, ConnectorError> {
        let mut req = self
            .client
            .get(format!("{}/models", self.base_url))
            .timeout(std::time::Duration::from_secs(5));
        if !self.api_key.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.api_key));
        }
        let response = req
            .send()
            .await
            .map_err(|error| crate::transport_error(&self.id, error))?;
        if !response.status().is_success() {
            return Err(crate::provider_http_error(&self.id, response).await);
        }
        let listing = crate::openai_chat::read_json(response).await?;
        let defaults = self.capabilities();
        Ok(crate::model_discovery::parse_openai_models(&listing)?
            .into_iter()
            .map(|model| model.into_model_info(&defaults))
            .collect())
    }

    async fn is_available(&self) -> bool {
        let mut req = self.client.get(format!("{}/models", self.base_url));
        if !self.api_key.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.api_key));
        }
        req.send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
        Ok(Box::new(VllmSession {
            provider_id: self.id.clone(),
            client: self.client.clone(),
            api_key: self.api_key.clone(),
            base_url: self.base_url.clone(),
            model: self.model.clone(),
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
