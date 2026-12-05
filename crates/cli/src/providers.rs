//! LLM provider registration shared by the interactive `starlings` CLI and the
//! `starlings-server` syscall daemon. Reads `config.llm_provider` (and the matching
//! API-key/env vars) and registers the corresponding `LlmProviderAdapter` with
//! the kernel connector, so `SendMessage` syscalls reach a real backend.

use std::sync::Arc;

use adapters::anthropic::AnthropicAdapter;
use adapters::azure_openai::AzureOpenAiAdapter;
use adapters::deepseek::DeepseekAdapter;
use adapters::gemini::GeminiAdapter;
use adapters::groq::GroqAdapter;
use adapters::huggingface::HuggingFaceAdapter;
use adapters::local::LocalLlmAdapter;
use adapters::openai::OpenAiAdapter;
use adapters::openai_compatible::OpenAiCompatibleAdapter;
use adapters::vllm::VllmAdapter;
use kernel::config::Config;
use kernel::connector::LlmProviderAdapter;
use kernel::AgentKernelImpl;

/// Register the LLM provider selected by `config.llm_provider` with the kernel,
/// together with its `[provider]` tool-offering settings and capability
/// overrides. A no-op for an unknown provider or a missing API key, so a
/// keyless boot still serves the non-LLM syscalls.
pub fn register_providers(kernel: &AgentKernelImpl, config: &Config) {
    let Some(adapter) = provider_from_config(config) else {
        return;
    };
    let id = adapter.id().clone();
    kernel
        .connector
        .set_tool_settings(&id, config.provider.tool_settings());
    kernel
        .connector
        .set_capability_overrides(&id, config.provider.capabilities.clone());
    if kernel.register_provider(adapter).is_ok() {
        report_tool_tier(kernel, &id);
    }
}

/// Register the smaller model named by `[models] auxiliary` as provider
/// [`AUXILIARY_PROVIDER_ID`](kernel::config::AUXILIARY_PROVIDER_ID): the
/// configured provider, its endpoint and key, serving that model. The
/// kernel then serves budget-stop summaries from it, and the orchestrator
/// its triage. A no-op without an auxiliary model or when the provider
/// cannot be built; the main model then serves everything.
pub fn register_auxiliary_model(kernel: &AgentKernelImpl, config: &Config) {
    let Some(model) = config.models.auxiliary() else {
        return;
    };
    let mut auxiliary = config.clone();
    auxiliary.default_model = model.to_string();
    // The main model's capability overrides describe the main model.
    auxiliary.provider.capabilities = kernel::connector::CapabilityOverrides::default();
    let Some(adapter) = provider_from_config(&auxiliary) else {
        tracing::warn!(
            provider = %config.llm_provider,
            "the auxiliary model could not be set up; the main model serves everything"
        );
        return;
    };
    let id: kernel::ProviderId = kernel::config::AUXILIARY_PROVIDER_ID.to_string();
    kernel
        .connector
        .set_tool_settings(&id, config.provider.tool_settings());
    if kernel
        .register_provider(Arc::new(AuxiliaryAdapter {
            id: id.clone(),
            inner: adapter,
        }))
        .is_ok()
    {
        kernel.set_auxiliary_provider(Some(id));
    }
}

/// The configured provider registered under another id, so a second model
/// of it can be selected by provider id.
struct AuxiliaryAdapter {
    id: kernel::ProviderId,
    inner: Arc<dyn LlmProviderAdapter>,
}

#[async_trait::async_trait]
impl LlmProviderAdapter for AuxiliaryAdapter {
    fn id(&self) -> &kernel::ProviderId {
        &self.id
    }
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn provider_type(&self) -> kernel::connector::ProviderType {
        self.inner.provider_type()
    }
    async fn is_available(&self) -> bool {
        self.inner.is_available().await
    }
    async fn create_session(
        &self,
    ) -> Result<Box<dyn kernel::connector::LlmSession>, kernel::ConnectorError> {
        self.inner.create_session().await
    }
    fn max_provider_attempts(&self) -> u32 {
        self.inner.max_provider_attempts()
    }
    fn capabilities(&self) -> kernel::connector::ProviderCapabilities {
        self.inner.capabilities()
    }
    async fn list_models(
        &self,
    ) -> Result<Vec<kernel::connector::ModelInfo>, kernel::ConnectorError> {
        self.inner.list_models().await
    }
    async fn unavailability_hint(&self) -> Option<String> {
        self.inner.unavailability_hint().await
    }
    fn sends_image_attachments(&self) -> bool {
        self.inner.sends_image_attachments()
    }
    async fn model_info(&self, model_id: &str) -> kernel::connector::ModelInfo {
        self.inner.model_info(model_id).await
    }
    fn translate_to_provider(&self, msg: &kernel::connector::StandardMessage) -> serde_json::Value {
        self.inner.translate_to_provider(msg)
    }
    fn translate_from_provider(
        &self,
        value: &serde_json::Value,
    ) -> Option<kernel::connector::StandardMessage> {
        self.inner.translate_from_provider(value)
    }
}

/// Wire desktop control into a kernel built from `config`: the launcher of
/// the separate helper process (the only driver the kernel talks to, and
/// what the kill switch kills) and the vision model behind `ui_locate`.
///
/// The helper is found through `[desktop] helper`, then
/// `STARLINGS_DESKTOP_HELPER`, then beside the running executable. With
/// none of them the desktop tools report that no helper was found.
pub fn install_desktop_control(kernel: &AgentKernelImpl, config: &Config) {
    kernel.install_desktop_driver(Arc::new(kernel::desktop::helper::HelperLauncher::new(
        config.desktop.resolved_helper(),
    )));
    register_desktop_grounding(kernel, config);
}

/// Environment variable holding the API key of the `[desktop.grounding]`
/// endpoint, when it needs one.
pub const DESKTOP_GROUNDING_KEY_ENV: &str = "STARLINGS_DESKTOP_GROUNDING_API_KEY";

/// Register the vision model behind `ui_locate` when `[desktop.grounding]`
/// names its own endpoint: any OpenAI-compatible server (a local vLLM or
/// llama.cpp serving a UI-grounding model, or a hosted one), registered
/// under the provider id from `provider`. With no `base_url` the id must be
/// a provider that is already registered. Requests still go through the
/// kernel connector, so budgets, rate limits and receipts apply.
pub fn register_desktop_grounding(kernel: &AgentKernelImpl, config: &Config) {
    let grounding = &config.desktop.grounding;
    let (Some(provider), Some(url)) = (
        grounding.provider.as_deref().filter(|id| !id.is_empty()),
        grounding.base_url.as_deref().filter(|url| !url.is_empty()),
    ) else {
        return;
    };
    use kernel::connector::AgentConnector;
    let id: kernel::ProviderId = provider.to_string();
    if kernel
        .connector
        .list_providers()
        .iter()
        .any(|registered| registered.id == id)
    {
        return;
    }
    let model = grounding.model.clone().unwrap_or_default();
    let mut adapter = OpenAiCompatibleAdapter::new(url, model)
        .with_id(provider)
        .with_name("Desktop grounding");
    if let Some(key) = std::env::var(DESKTOP_GROUNDING_KEY_ENV)
        .ok()
        .filter(|key| !key.is_empty())
    {
        adapter = adapter.with_api_key(key);
    }
    // A grounding model is a vision model by definition.
    kernel.connector.set_capability_overrides(
        &id,
        kernel::connector::CapabilityOverrides {
            vision: Some(true),
            ..kernel::connector::CapabilityOverrides::default()
        },
    );
    let _ = kernel.register_provider(Arc::new(adapter));
}

/// First non-empty value among the configured key slot and the named
/// environment variables.
fn api_key(config: &Config, slot: &str, variables: &[&str]) -> Option<String> {
    config
        .get_api_key(slot)
        .map(str::to_string)
        .or_else(|| {
            config
                .provider
                .api_key_env
                .as_deref()
                .and_then(|name| std::env::var(name).ok())
        })
        .or_else(|| variables.iter().find_map(|name| std::env::var(name).ok()))
        .filter(|key| !key.is_empty())
}

/// `[provider] base_url`, else the named environment variable.
fn base_url(config: &Config, variable: &str) -> Option<String> {
    config
        .provider
        .base_url
        .clone()
        .or_else(|| std::env::var(variable).ok())
        .filter(|url| !url.is_empty())
}

/// Apply the settings every OpenAI-compatible preset shares.
fn configure_compatible(
    adapter: OpenAiCompatibleAdapter,
    config: &Config,
    base_url_variable: &str,
) -> OpenAiCompatibleAdapter {
    let adapter = adapter.with_overrides(config.provider.capabilities.clone());
    match base_url(config, base_url_variable) {
        Some(url) => adapter.with_base_url(url),
        None => adapter,
    }
}

/// Build the adapter selected by `config.llm_provider` without registering
/// it. `None` for an unknown provider or one whose required key or endpoint
/// is missing.
pub fn provider_from_config(config: &Config) -> Option<Arc<dyn LlmProviderAdapter>> {
    let adapter: Arc<dyn LlmProviderAdapter> = match config.llm_provider.as_str() {
        "azure-openai" => {
            let endpoint = config
                .azure_endpoint
                .clone()
                .or_else(|| std::env::var("AZURE_OPENAI_ENDPOINT").ok())
                .unwrap_or_default();
            let deployment = config
                .azure_deployment
                .clone()
                .or_else(|| std::env::var("AZURE_OPENAI_DEPLOYMENT").ok())
                .unwrap_or_else(|| "gpt-4o".into());
            let key = config
                .get_api_key("azure-openai")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("AZURE_OPENAI_API_KEY").ok())
                .unwrap_or_default();
            let version = config
                .azure_api_version
                .clone()
                .or_else(|| std::env::var("AZURE_OPENAI_API_VERSION").ok())
                .unwrap_or_else(|| "2024-08-01-preview".into());
            if !key.is_empty() {
                let adapter =
                    AzureOpenAiAdapter::new(endpoint, deployment, key).with_api_version(version);
                return Some(Arc::new(adapter));
            }
            return None;
        }
        "openai" => {
            if let Some(key) = config
                .get_api_key("openai")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("OPENAI_API_KEY").ok())
            {
                let adapter = OpenAiAdapter::new(key).with_model(config.default_model.clone());
                return Some(Arc::new(adapter));
            }
            return None;
        }
        "anthropic" => {
            if let Some(key) = config
                .get_api_key("anthropic")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("ANTHROPIC_API_KEY").ok())
            {
                let adapter = AnthropicAdapter::new(key).with_model(config.default_model.clone());
                return Some(Arc::new(adapter));
            }
            return None;
        }
        "groq" => {
            if let Some(key) = config
                .get_api_key("groq")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("GROQ_API_KEY").ok())
            {
                let adapter = GroqAdapter::new(key).with_model(config.default_model.clone());
                return Some(Arc::new(adapter));
            }
            return None;
        }
        "deepseek" => {
            if let Some(key) = config
                .get_api_key("deepseek")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("DEEPSEEK_API_KEY").ok())
            {
                let adapter = DeepseekAdapter::new(key).with_model(config.default_model.clone());
                return Some(Arc::new(adapter));
            }
            return None;
        }
        "local" => {
            let url = config
                .get_api_key("local")
                .unwrap_or("http://localhost:11434")
                .to_string();
            return Some(Arc::new(
                LocalLlmAdapter::new(url, config.default_model.clone())
                    .with_overrides(config.provider.capabilities.clone()),
            ));
        }
        "gemini" => {
            if let Some(key) = config
                .get_api_key("gemini")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("GEMINI_API_KEY").ok())
            {
                let adapter = GeminiAdapter::new(key).with_model(config.default_model.clone());
                return Some(Arc::new(adapter));
            }
            return None;
        }
        "vllm" => {
            // vLLM is self-hosted; the API key is optional. A configured base URL
            // can be supplied via the `local`-style key slot or the env var.
            let key = config
                .get_api_key("vllm")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("VLLM_API_KEY").ok())
                .unwrap_or_default();
            let mut adapter = VllmAdapter::new(key).with_model(config.default_model.clone());
            if let Some(url) = base_url(config, "VLLM_BASE_URL") {
                adapter = adapter.with_base_url(url);
            }
            return Some(Arc::new(adapter));
        }
        "huggingface" => {
            if let Some(key) = config
                .get_api_key("huggingface")
                .map(|s| s.to_string())
                .or_else(|| std::env::var("HUGGINGFACE_API_KEY").ok())
                .or_else(|| std::env::var("HF_API_KEY").ok())
            {
                let mut adapter =
                    HuggingFaceAdapter::new(key).with_model(config.default_model.clone());
                if config.huggingface_api_mode
                    == kernel::config::HuggingFaceApiMode::ChatCompletions
                {
                    adapter = adapter.with_chat_completions();
                }
                if let Some(url) = &config.huggingface_base_url {
                    adapter = adapter.with_base_url(url.clone());
                }
                return Some(Arc::new(adapter));
            }
            return None;
        }
        // In-process GGUF inference — no network, no sidecar. Only compiled with
        // `--features candle`; reads the model + tokenizer paths from the env
        // (STARLINGS_GGUF_MODEL / STARLINGS_TOKENIZER). A load failure or missing
        // model degrades to a logged warning, leaving the non-LLM syscalls live.
        #[cfg(feature = "candle")]
        "on-device" => match adapters::on_device::OnDeviceConfig::from_env() {
            Some(cfg) => match adapters::on_device::OnDeviceLlmAdapter::load(cfg) {
                Ok(adapter) => {
                    return Some(Arc::new(adapter));
                }
                Err(e) => {
                    tracing::error!("on-device model load failed: {e}");
                    return None;
                }
            },
            None => {
                tracing::warn!(
                    "llm_provider=on-device but STARLINGS_GGUF_MODEL/STARLINGS_TOKENIZER are unset"
                );
                return None;
            }
        },
        // Any server that speaks the OpenAI chat-completions API. The key is
        // optional: self-hosted servers usually have none.
        "openai-compatible" => {
            let Some(url) = base_url(config, "OPENAI_COMPATIBLE_BASE_URL") else {
                tracing::warn!(
                    "llm_provider=openai-compatible needs `base_url` under [provider] \
                     (or OPENAI_COMPATIBLE_BASE_URL)"
                );
                return None;
            };
            let key = api_key(config, "openai-compatible", &["OPENAI_COMPATIBLE_API_KEY"])
                .unwrap_or_default();
            Arc::new(
                OpenAiCompatibleAdapter::new(url, config.default_model.clone())
                    .with_api_key(key)
                    .with_overrides(config.provider.capabilities.clone()),
            )
        }
        // Presets: thin configurations of the generic adapter.
        "glyd" => {
            let key = api_key(config, "glyd", &["GLYD_API_KEY"]).unwrap_or_default();
            Arc::new(
                configure_compatible(
                    OpenAiCompatibleAdapter::glyd(config.default_model.clone()),
                    config,
                    "GLYD_BASE_URL",
                )
                .with_api_key(key),
            )
        }
        "openrouter" => {
            let Some(key) = api_key(config, "openrouter", &["OPENROUTER_API_KEY"]) else {
                tracing::warn!("llm_provider=openrouter but OPENROUTER_API_KEY is unset");
                return None;
            };
            Arc::new(configure_compatible(
                OpenAiCompatibleAdapter::openrouter(key, config.default_model.clone()),
                config,
                "OPENROUTER_BASE_URL",
            ))
        }
        "llamacpp" => {
            let key = api_key(config, "llamacpp", &["LLAMACPP_API_KEY"]).unwrap_or_default();
            Arc::new(
                configure_compatible(
                    OpenAiCompatibleAdapter::llamacpp(config.default_model.clone()),
                    config,
                    "LLAMACPP_BASE_URL",
                )
                .with_api_key(key),
            )
        }
        _ => return None,
    };
    Some(adapter)
}

/// Tell the operator at boot when tools will not be sent natively.
///
/// A primary that cannot call tools is still served, through a fallback
/// tier (constrained JSON output, or tool descriptions in the prompt). That
/// is weaker than native calling, so it should be visible at start-up rather
/// than inferred from bad answers.
fn report_tool_tier(kernel: &AgentKernelImpl, provider: &kernel::ProviderId) {
    match kernel.connector.tool_tier(provider) {
        Some(kernel::connector::ToolCallTier::JsonSchema) => tracing::warn!(
            provider = %provider,
            "tools are offered through JSON-schema constrained output, one call per reply"
        ),
        Some(kernel::connector::ToolCallTier::Prompt) => tracing::warn!(
            provider = %provider,
            "provider does not support tool calling; agent tool use will depend on \
             the model emitting tool intent as plain text"
        ),
        Some(kernel::connector::ToolCallTier::Native) | None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel::connector::{CapabilityOverrides, ProviderType, ToolCallTier, ToolMode};

    #[tokio::test]
    async fn desktop_control_gets_its_driver_and_its_grounding_provider() {
        use kernel::connector::AgentConnector;
        let mut config = config("openai");
        config.desktop.enabled = true;
        config.desktop.helper = Some("/nonexistent/starlings-desktop-helper".into());
        config.desktop.grounding.provider = Some("grounder".into());
        config.desktop.grounding.model = Some("ui-vision".into());
        config.desktop.grounding.base_url = Some("http://127.0.0.1:9/v1".into());
        let kernel = AgentKernelImpl::new().expect("kernel");
        kernel.configure_desktop(config.desktop.clone());
        kernel.set_desktop_attended(true);
        let before = kernel.desktop().availability().expect_err("no driver yet");
        assert!(before.contains("no desktop driver"), "{before}");

        install_desktop_control(&kernel, &config);

        // The driver is installed: what is missing now is the helper file.
        let after = kernel.desktop().availability().expect_err("no helper");
        assert!(!after.contains("no desktop driver"), "{after}");
        assert!(after.contains("helper"), "{after}");
        assert!(kernel
            .connector
            .list_providers()
            .iter()
            .any(|provider| provider.id == "grounder"));
    }

    fn config(provider: &str) -> Config {
        Config {
            llm_provider: provider.into(),
            default_model: "fixture-model".into(),
            ..Config::default()
        }
    }

    #[test]
    fn presets_resolve_to_the_generic_adapter_with_their_own_identity() {
        // Explicit addresses keep the test independent of a developer's
        // *_BASE_URL environment.
        let mut glyd = config("glyd");
        glyd.provider.base_url = Some("http://127.0.0.1:8000/v1".into());
        let adapter = provider_from_config(&glyd).expect("glyd needs no key");
        assert_eq!(adapter.id(), "glyd");
        assert_eq!(adapter.name(), "Glyd");
        assert_eq!(adapter.provider_type(), ProviderType::Local);
        assert!(adapter.capabilities().model_discovery);
        assert!(adapter.capabilities().json_schema_output);

        let mut llamacpp = config("llamacpp");
        llamacpp.provider.base_url = Some("http://127.0.0.1:8080/v1".into());
        let adapter = provider_from_config(&llamacpp).expect("llama.cpp needs no key");
        assert_eq!(adapter.id(), "llamacpp");
        assert_eq!(adapter.provider_type(), ProviderType::Local);

        let mut openrouter = config("openrouter");
        openrouter.set_api_key("openrouter", "sk-test".into());
        let adapter = provider_from_config(&openrouter).expect("key supplied in config");
        assert_eq!(adapter.id(), "openrouter");
        assert_eq!(adapter.provider_type(), ProviderType::Cloud);

        let mut generic = config("openai-compatible");
        generic.provider.base_url = Some("https://models.example.test/v1".into());
        let adapter = provider_from_config(&generic).expect("base_url supplied");
        assert_eq!(adapter.id(), "openai-compatible");
        assert_eq!(adapter.provider_type(), ProviderType::Cloud);

        let mut vllm = config("vllm");
        vllm.provider.base_url = Some("http://127.0.0.1:8000/v1".into());
        let adapter = provider_from_config(&vllm).expect("vLLM needs no key");
        assert_eq!(adapter.id(), "vllm");
        assert!(adapter.capabilities().tool_calls);

        assert!(provider_from_config(&config("no-such-provider")).is_none());
    }

    #[test]
    fn the_generic_provider_requires_an_endpoint() {
        if std::env::var_os("OPENAI_COMPATIBLE_BASE_URL").is_some() {
            return;
        }
        assert!(provider_from_config(&config("openai-compatible")).is_none());
    }

    #[test]
    fn configured_capabilities_reach_the_adapter() {
        let mut generic = config("openai-compatible");
        generic.provider.base_url = Some("http://127.0.0.1:9/v1".into());
        generic.provider.capabilities = CapabilityOverrides {
            context_window: Some(8192),
            tool_calls: Some(false),
            json_schema_output: Some(true),
            ..Default::default()
        };
        let adapter = provider_from_config(&generic).unwrap();
        let capabilities = adapter.capabilities();
        assert_eq!(capabilities.context_window, Some(8192));
        assert!(!capabilities.tool_calls);
        assert!(capabilities.json_schema_output);

        let mut local = config("local");
        local.provider.capabilities.context_window = Some(16384);
        let adapter = provider_from_config(&local).unwrap();
        assert_eq!(adapter.capabilities().context_window, Some(16384));
    }

    #[tokio::test]
    async fn registration_applies_tool_settings_and_overrides_to_the_connector() {
        let kernel = AgentKernelImpl::new().unwrap();
        let mut glyd = config("glyd");
        glyd.provider.base_url = Some("http://127.0.0.1:9/v1".into());
        glyd.provider.tool_mode = ToolMode::Auto;
        glyd.provider.capabilities.tool_calls = Some(false);
        register_providers(&kernel, &glyd);

        let id = "glyd".to_string();
        let settings = kernel.connector.tool_settings(&id);
        assert_eq!(settings.max_offered_tools, 25);
        assert!(settings.core_tools.contains(&"read_file".to_string()));
        // No native tools, but the preset can constrain output: middle tier.
        assert_eq!(
            kernel.connector.tool_tier(&id),
            Some(ToolCallTier::JsonSchema)
        );

        let forced = AgentKernelImpl::new().unwrap();
        glyd.provider.tool_mode = ToolMode::Prompt;
        register_providers(&forced, &glyd);
        assert_eq!(forced.connector.tool_tier(&id), Some(ToolCallTier::Prompt));

        // An unknown provider registers nothing and does not panic.
        let empty = AgentKernelImpl::new().unwrap();
        register_providers(&empty, &config("no-such-provider"));
        assert!(empty
            .connector
            .tool_tier(&"no-such-provider".to_string())
            .is_none());
    }
}
