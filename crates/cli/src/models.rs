//! Model listing for the configured provider (`starlings models`).
//!
//! Builds the adapter the kernel would register, asks it for its models, and
//! lays the operator's `[provider.capabilities]` overrides over the
//! configured model. No kernel is booted and nothing is persisted. A
//! provider that cannot be reached, or that has no listing, still yields the
//! configured model with its configured and default capabilities.

use kernel::config::Config;
use kernel::connector::{ModelInfo, ModelSource, ToolCallTier};
use serde::Serialize;

use crate::providers::provider_from_config;

/// What `starlings models` reports.
#[derive(Debug, Clone, Serialize)]
pub struct ModelListing {
    /// Provider identifier, as registered with the kernel.
    pub provider: String,
    /// Operator-facing provider name.
    pub provider_name: String,
    /// The model agents will use.
    pub configured_model: String,
    /// How tools will reach the configured model.
    pub tool_tier: ToolCallTier,
    /// Why discovery produced nothing, when it was attempted and failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_error: Option<String>,
    /// Discovered models; always includes the configured model.
    pub models: Vec<ModelInfo>,
}

/// List the configured provider's models and capabilities.
///
/// Returns an error only when no provider can be built from `config`
/// (unknown name, or a required key or endpoint is missing). Discovery
/// failure is reported in [`ModelListing::discovery_error`].
pub async fn list_models(config: &Config) -> Result<ModelListing, String> {
    let adapter = provider_from_config(config).ok_or_else(|| {
        format!(
            "no provider could be configured for llm_provider = \"{}\": the name is unknown, or \
             its API key or endpoint is missing (see docs/PROVIDERS.md)",
            config.llm_provider
        )
    })?;
    let configured_model = match adapter.create_session().await {
        Ok(session) => session.model_id().to_string(),
        Err(_) => config.default_model.clone(),
    };
    let overrides = &config.provider.capabilities;
    let (mut models, discovery_error) = match adapter.list_models().await {
        Ok(models) => (models, None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    match models.iter_mut().find(|model| model.id == configured_model) {
        Some(configured) => overrides.apply(configured),
        None => {
            let mut configured = if discovery_error.is_some() {
                // Do not ask an unreachable endpoint a second time.
                ModelInfo::new(
                    configured_model.clone(),
                    adapter.capabilities(),
                    ModelSource::Default,
                )
            } else {
                adapter.model_info(&configured_model).await
            };
            overrides.apply(&mut configured);
            models.push(configured);
        }
    }
    let tool_tier = models
        .iter()
        .find(|model| model.id == configured_model)
        .map(|model| ToolCallTier::select(config.provider.tool_mode, &model.capabilities))
        .unwrap_or(ToolCallTier::Prompt);
    Ok(ModelListing {
        provider: adapter.id().clone(),
        provider_name: adapter.name().to_string(),
        configured_model,
        tool_tier,
        discovery_error,
        models,
    })
}

fn flag(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn source(source: ModelSource) -> &'static str {
    match source {
        ModelSource::Discovered => "discovered",
        ModelSource::Configured => "configured",
        ModelSource::Default => "default",
    }
}

fn tier(tier: ToolCallTier) -> &'static str {
    match tier {
        ToolCallTier::Native => "native",
        ToolCallTier::JsonSchema => "json-schema",
        ToolCallTier::Prompt => "prompt",
    }
}

/// Render a listing as an aligned text table.
pub fn render_table(listing: &ModelListing) -> String {
    let mut out = format!(
        "Provider: {} ({})\nModel:    {}\nTools:    {} tier\n",
        listing.provider_name,
        listing.provider,
        listing.configured_model,
        tier(listing.tool_tier)
    );
    if let Some(error) = &listing.discovery_error {
        out.push_str(&format!(
            "Discovery failed ({error}); showing configured and default values.\n"
        ));
    }
    let width = listing
        .models
        .iter()
        .map(|model| model.id.chars().count())
        .max()
        .unwrap_or(5)
        .max(5);
    out.push_str(&format!(
        "\n  {:<width$}  {:>9}  {:>7}  {:<5}  {:<6}  {:<6}  {:<9}  {}\n",
        "MODEL", "CONTEXT", "OUTPUT", "TOOLS", "SCHEMA", "VISION", "REASONING", "SOURCE"
    ));
    for model in &listing.models {
        let number = |value: Option<u32>| value.map_or_else(|| "-".to_string(), |v| v.to_string());
        let marker = if model.id == listing.configured_model {
            '*'
        } else {
            ' '
        };
        out.push_str(&format!(
            "{marker} {:<width$}  {:>9}  {:>7}  {:<5}  {:<6}  {:<6}  {:<9}  {}\n",
            model.id,
            number(model.context_window),
            number(model.capabilities.max_output_tokens),
            flag(model.capabilities.tool_calls),
            flag(model.capabilities.json_schema_output),
            flag(model.capabilities.vision),
            flag(model.capabilities.reasoning_content),
            source(model.source),
        ));
    }
    out.push_str("\n* configured model. Override values under [provider.capabilities].\n");
    out
}
