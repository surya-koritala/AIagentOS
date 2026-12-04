//! Generic adapter for any server that speaks the OpenAI chat-completions
//! API, plus presets that are thin configurations of it.
//!
//! The adapter talks HTTP only: `POST {base}/chat/completions` for requests
//! and `GET {base}/models` for discovery. Nothing here links a vendor's code.
//! A preset ([`OpenAiCompatibleAdapter::glyd`],
//! [`OpenAiCompatibleAdapter::openrouter`],
//! [`OpenAiCompatibleAdapter::llamacpp`]) only fills in a default address,
//! starting capabilities and, for a local server, the hint shown when nothing
//! is listening.
//!
//! Capabilities are resolved per model in three layers: the adapter's
//! defaults, then what the model listing reports, then the operator's
//! [`CapabilityOverrides`], which always win.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use kernel::connector::*;
use kernel::{ConnectorError, ProviderId};

/// Default address of a local Glyd server (`glyd serve`), per its API notes.
pub const GLYD_DEFAULT_BASE_URL: &str = "http://127.0.0.1:8000/v1";
/// OpenRouter's OpenAI-compatible endpoint.
pub const OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api/v1";
/// Default address of a local llama.cpp server (`llama-server`).
pub const LLAMACPP_DEFAULT_BASE_URL: &str = "http://127.0.0.1:8080/v1";

/// Time allowed for a discovery or availability request.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Connection details shared by an adapter and the sessions it creates.
struct Endpoint {
    provider_id: ProviderId,
    client: reqwest::Client,
    api_key: String,
    base_url: String,
    model: String,
    /// Shown instead of the transport error when nothing is listening.
    connection_hint: Option<String>,
}

impl Endpoint {
    fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.base_url.trim_end_matches('/'))
    }

    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.api_key.is_empty() {
            request
        } else {
            request.bearer_auth(&self.api_key)
        }
    }

    fn chat<B: serde::Serialize + ?Sized>(&self, body: &B) -> reqwest::RequestBuilder {
        self.authorize(self.client.post(self.url("chat/completions")).json(body))
    }

    fn not_running(&self) -> Option<ConnectorError> {
        self.connection_hint
            .as_ref()
            .map(|hint| ConnectorError::ConnectionFailed(hint.clone()))
    }

    fn transport_error(&self, error: reqwest::Error) -> ConnectorError {
        if error.is_connect() {
            if let Some(explained) = self.not_running() {
                return explained;
            }
        }
        crate::transport_error(&self.provider_id, error)
    }

    /// Replace a bare connection failure from a shared code path with the
    /// "not running" hint, but only when a probe confirms the server refuses
    /// connections.
    async fn explain(&self, error: ConnectorError) -> ConnectorError {
        if !matches!(error, ConnectorError::ConnectionFailed(_)) || self.connection_hint.is_none() {
            return error;
        }
        let probe = self
            .authorize(self.client.get(self.url("models")))
            .timeout(DISCOVERY_TIMEOUT)
            .send()
            .await;
        match probe {
            Err(probe_error) if probe_error.is_connect() => self.not_running().unwrap_or(error),
            _ => error,
        }
    }

    async fn get_json(&self, url: String) -> Result<serde_json::Value, ConnectorError> {
        let response = self
            .authorize(self.client.get(url))
            .timeout(DISCOVERY_TIMEOUT)
            .send()
            .await
            .map_err(|error| self.transport_error(error))?;
        if !response.status().is_success() {
            return Err(crate::provider_http_error(&self.provider_id, response).await);
        }
        crate::openai_chat::read_json(response).await
    }

    async fn complete<B: serde::Serialize>(&self, body: B) -> Result<LlmResponse, ConnectorError> {
        let response = self
            .chat(&body)
            .send()
            .await
            .map_err(|error| self.transport_error(error))?;
        if !response.status().is_success() {
            return Err(crate::provider_http_error(&self.provider_id, response).await);
        }
        crate::openai_chat::response(response, &self.provider_id).await
    }
}

/// Adapter for an OpenAI-compatible chat-completions endpoint.
pub struct OpenAiCompatibleAdapter {
    name: String,
    endpoint: Endpoint,
    provider_type: Option<ProviderType>,
    defaults: ProviderCapabilities,
    overrides: CapabilityOverrides,
    /// Also read llama.cpp's `/props` for the context the server runs with.
    probe_props: bool,
    /// Models from the last successful discovery, before overrides.
    discovered: Arc<RwLock<Option<Vec<ModelInfo>>>>,
}

impl OpenAiCompatibleAdapter {
    /// An adapter for the endpoint at `base_url` (including any `/v1`
    /// suffix) serving `model`. No API key is sent unless one is set with
    /// [`with_api_key`](Self::with_api_key).
    pub fn new(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            name: "OpenAI-compatible".into(),
            endpoint: Endpoint {
                provider_id: "openai-compatible".into(),
                client: reqwest::Client::new(),
                api_key: String::new(),
                base_url: base_url.into(),
                model: model.into(),
                connection_hint: None,
            },
            provider_type: None,
            defaults: ProviderCapabilities {
                native_streaming: true,
                tool_calls: true,
                parallel_tool_calls: true,
                prompt_cancellation: true,
                model_discovery: true,
                api_family: "openai-compatible-v1".into(),
                ..Default::default()
            },
            overrides: CapabilityOverrides::default(),
            probe_props: false,
            discovered: Arc::new(RwLock::new(None)),
        }
    }

    /// Preset for a local Glyd server. Glyd reports its context as
    /// `max_model_len`, returns reasoning in `reasoning_content`, and can
    /// hold a reply or a forced call to a JSON schema.
    pub fn glyd(model: impl Into<String>) -> Self {
        let mut adapter = Self::new(GLYD_DEFAULT_BASE_URL, model)
            .with_id("glyd")
            .with_name("Glyd");
        adapter.defaults.json_schema_output = true;
        adapter.defaults.forced_tool_choice = true;
        adapter.defaults.reasoning_content = true;
        adapter.refresh_glyd_hint();
        adapter
    }

    /// Preset for OpenRouter. Per-model limits and supported parameters come
    /// from its model listing.
    pub fn openrouter(api_key: impl Into<String>, model: impl Into<String>) -> Self {
        Self::new(OPENROUTER_BASE_URL, model)
            .with_id("openrouter")
            .with_name("OpenRouter")
            .with_api_key(api_key)
            .with_provider_type(ProviderType::Cloud)
    }

    /// Preset for a local llama.cpp server. The context the server was
    /// started with is read from `/props`, because its model listing reports
    /// the training window instead.
    pub fn llamacpp(model: impl Into<String>) -> Self {
        let mut adapter = Self::new(LLAMACPP_DEFAULT_BASE_URL, model)
            .with_id("llamacpp")
            .with_name("llama.cpp");
        adapter.defaults.json_schema_output = true;
        adapter.probe_props = true;
        adapter
    }

    fn refresh_glyd_hint(&mut self) {
        self.endpoint.connection_hint = Some(format!(
            "the local Glyd server is not running at {}. Start it with `glyd serve <MODEL>` \
             (for example `glyd serve Qwen/Qwen3.5-9B:linnet`). It listens on 127.0.0.1:8000, or \
             the next free port up to 8020 when 8000 is busy; if it reports another port, set \
             `base_url` under `[provider]`",
            self.endpoint.base_url
        ));
    }

    /// Provider identifier used for registration and routing.
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.endpoint.provider_id = id.into();
        self
    }

    /// Operator-facing provider name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Bearer token sent with every request. Empty sends none.
    pub fn with_api_key(mut self, api_key: impl Into<String>) -> Self {
        self.endpoint.api_key = api_key.into();
        self
    }

    /// Replace the endpoint address.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.endpoint.base_url = base_url.into();
        if self.endpoint.provider_id == "glyd" {
            self.refresh_glyd_hint();
        }
        self
    }

    /// Replace the served model.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.endpoint.model = model.into();
        self
    }

    /// Declare the endpoint local or cloud for failover routing. Without
    /// this, a loopback address is local and anything else is cloud.
    pub fn with_provider_type(mut self, provider_type: ProviderType) -> Self {
        self.provider_type = Some(provider_type);
        self
    }

    /// Operator capability values; they win over discovery and defaults.
    pub fn with_overrides(mut self, overrides: CapabilityOverrides) -> Self {
        self.overrides = overrides;
        self
    }

    /// Message reported when the endpoint refuses connections.
    pub fn with_connection_hint(mut self, hint: impl Into<String>) -> Self {
        self.endpoint.connection_hint = Some(hint.into());
        self
    }

    /// The endpoint address in use.
    pub fn base_url(&self) -> &str {
        &self.endpoint.base_url
    }

    /// The model this adapter serves.
    pub fn model(&self) -> &str {
        &self.endpoint.model
    }

    fn cached(&self, model_id: &str) -> Option<ModelInfo> {
        self.discovered
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()?
            .iter()
            .find(|model| model.id == model_id)
            .cloned()
    }

    /// Defaults, then discovery (when cached), then overrides.
    fn effective(&self, model_id: &str) -> ModelInfo {
        let mut info = self.cached(model_id).unwrap_or_else(|| {
            ModelInfo::new(model_id, self.defaults.clone(), ModelSource::Default)
        });
        if model_id == self.endpoint.model {
            self.overrides.apply(&mut info);
        }
        info
    }

    async fn discover(&self) -> Result<Vec<ModelInfo>, ConnectorError> {
        let listing = self.endpoint.get_json(self.endpoint.url("models")).await?;
        let mut models: Vec<ModelInfo> = crate::model_discovery::parse_openai_models(&listing)?
            .into_iter()
            .map(|model| model.into_model_info(&self.defaults))
            .collect();
        if self.probe_props {
            // Optional refinement: failure leaves the listing's values.
            let root = self.endpoint.base_url.trim_end_matches('/');
            let root = root.strip_suffix("/v1").unwrap_or(root);
            if let Ok(props) = self.endpoint.get_json(format!("{root}/props")).await {
                if let Some(context) = crate::model_discovery::parse_llamacpp_props(&props) {
                    for model in &mut models {
                        model.set_context_window(Some(context));
                    }
                }
            }
        }
        *self
            .discovered
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(models.clone());
        Ok(models)
    }
}

fn is_loopback(base_url: &str) -> bool {
    let host = base_url
        .split_once("://")
        .map_or(base_url, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default()
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

struct OpenAiCompatibleSession {
    endpoint: Arc<Endpoint>,
    model_info: ModelInfo,
}

impl OpenAiCompatibleSession {
    fn streaming_request(
        &self,
        messages: &[StandardMessage],
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
    ) -> reqwest::RequestBuilder {
        let body = crate::streaming::openai_streaming_body(
            messages,
            tools,
            options,
            Some(&self.endpoint.model),
        );
        self.endpoint.chat(&body)
    }

    async fn stream(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
        events: Option<ProviderEventSink>,
    ) -> Result<LlmResponse, ConnectorError> {
        match crate::streaming::send_openai_stream_controlled(
            &self.endpoint.provider_id,
            self.streaming_request(&messages, tools, options),
            options,
            cancellation,
            events,
        )
        .await
        {
            Ok(response) => Ok(response),
            Err(error) => Err(self.endpoint.explain(error).await),
        }
    }
}

#[async_trait::async_trait]
impl LlmSession for OpenAiCompatibleSession {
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
        let body =
            crate::openai_chat::request(&messages, tools, options, Some(&self.endpoint.model));
        self.endpoint.complete(body).await
    }

    async fn send_structured(
        &self,
        messages: Vec<StandardMessage>,
        output: &StructuredOutput,
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        let body = crate::openai_chat::structured_request(
            &messages,
            output,
            options,
            Some(&self.endpoint.model),
        );
        crate::streaming::controlled_provider_future(
            &self.endpoint.provider_id,
            options,
            cancellation,
            self.endpoint.complete(body),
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
        self.stream(messages, tools, options, &cancellation, None)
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

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }

    fn provider_id(&self) -> &ProviderId {
        &self.endpoint.provider_id
    }

    fn model_id(&self) -> &str {
        &self.endpoint.model
    }

    fn model_info(&self) -> Option<ModelInfo> {
        Some(self.model_info.clone())
    }
}

#[async_trait::async_trait]
impl LlmProviderAdapter for OpenAiCompatibleAdapter {
    fn id(&self) -> &ProviderId {
        &self.endpoint.provider_id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn provider_type(&self) -> ProviderType {
        self.provider_type.clone().unwrap_or_else(|| {
            if is_loopback(&self.endpoint.base_url) {
                ProviderType::Local
            } else {
                ProviderType::Cloud
            }
        })
    }

    fn sends_image_attachments(&self) -> bool {
        // The shared request builder turns attachments into image content.
        true
    }

    fn capabilities(&self) -> ProviderCapabilities {
        self.effective(&self.endpoint.model).capabilities
    }

    async fn list_models(&self) -> Result<Vec<ModelInfo>, ConnectorError> {
        let mut models = self.discover().await?;
        match models
            .iter_mut()
            .find(|model| model.id == self.endpoint.model)
        {
            Some(configured) => self.overrides.apply(configured),
            // A server may answer to a name it does not list (an alias, or a
            // path): still describe the model that will be used.
            None => models.push(self.effective(&self.endpoint.model)),
        }
        Ok(models)
    }

    async fn model_info(&self, model_id: &str) -> ModelInfo {
        // One listing per adapter: a gateway's catalogue can be large, and
        // every agent session asks. `list_models` always refreshes.
        let already_discovered = self
            .discovered
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        if already_discovered {
            return self.effective(model_id);
        }
        if let Err(error) = self.discover().await {
            tracing::warn!(
                provider = %self.endpoint.provider_id,
                model = %model_id,
                %error,
                "model discovery failed; using configured and default capabilities"
            );
        }
        self.effective(model_id)
    }

    async fn unavailability_hint(&self) -> Option<String> {
        self.endpoint.connection_hint.as_ref()?;
        let probe = self
            .endpoint
            .authorize(self.endpoint.client.get(self.endpoint.url("models")))
            .timeout(DISCOVERY_TIMEOUT)
            .send()
            .await;
        match probe {
            // Only a refused connection means "not running"; an HTTP error
            // from a live server is a different problem.
            Err(error) if error.is_connect() => self.endpoint.connection_hint.clone(),
            _ => None,
        }
    }

    async fn is_available(&self) -> bool {
        self.endpoint
            .authorize(self.endpoint.client.get(self.endpoint.url("models")))
            .timeout(DISCOVERY_TIMEOUT)
            .send()
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false)
    }

    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
        Ok(Box::new(OpenAiCompatibleSession {
            endpoint: Arc::new(Endpoint {
                provider_id: self.endpoint.provider_id.clone(),
                client: self.endpoint.client.clone(),
                api_key: self.endpoint.api_key.clone(),
                base_url: self.endpoint.base_url.clone(),
                model: self.endpoint.model.clone(),
                connection_hint: self.endpoint.connection_hint.clone(),
            }),
            model_info: self.effective(&self.endpoint.model),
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
