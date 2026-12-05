//! Model discovery for OpenAI-compatible and Ollama endpoints.
//!
//! `GET {base}/models` is the one listing every OpenAI-compatible server
//! implements, but each reports a model's limits under its own field names.
//! This module reads the documented spellings and turns them into
//! [`ModelInfo`] values; anything a server does not report keeps the
//! adapter's own default.

use kernel::connector::{ModelInfo, ModelSource, ProviderCapabilities, ReasoningEffortParameter};
use kernel::ConnectorError;
use serde_json::Value;

/// Upper bound on models read from one listing.
const MAX_MODELS: usize = 2_048;
/// Upper bound on a model identifier.
const MAX_MODEL_ID_BYTES: usize = 1_024;

/// What one listing entry says about a model. `None` means "not reported".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DiscoveredModel {
    pub(crate) id: String,
    pub(crate) context_window: Option<u32>,
    pub(crate) max_output_tokens: Option<u32>,
    pub(crate) tool_calls: Option<bool>,
    pub(crate) json_schema_output: Option<bool>,
    pub(crate) vision: Option<bool>,
    pub(crate) reasoning_content: Option<bool>,
    pub(crate) prompt_caching: Option<bool>,
    pub(crate) reasoning_effort: Option<ReasoningEffortParameter>,
}

impl DiscoveredModel {
    /// Lay the discovered values over an adapter's default capabilities.
    pub(crate) fn into_model_info(self, defaults: &ProviderCapabilities) -> ModelInfo {
        let mut capabilities = defaults.clone();
        if let Some(context_window) = self.context_window {
            capabilities.context_window = Some(context_window);
        }
        if let Some(max_output_tokens) = self.max_output_tokens {
            capabilities.max_output_tokens = Some(max_output_tokens);
        }
        if let Some(tool_calls) = self.tool_calls {
            capabilities.tool_calls = tool_calls;
            if !tool_calls {
                capabilities.parallel_tool_calls = false;
                capabilities.forced_tool_choice = false;
            }
        }
        if let Some(json_schema_output) = self.json_schema_output {
            capabilities.json_schema_output = json_schema_output;
        }
        if let Some(vision) = self.vision {
            capabilities.vision = vision;
        }
        if let Some(reasoning_content) = self.reasoning_content {
            capabilities.reasoning_content = reasoning_content;
        }
        if let Some(prompt_caching) = self.prompt_caching {
            capabilities.prompt_caching = prompt_caching;
        }
        if let Some(reasoning_effort) = self.reasoning_effort {
            capabilities.reasoning_effort = reasoning_effort;
        }
        ModelInfo::new(self.id, capabilities, ModelSource::Discovered)
    }
}

fn positive_u32(value: &Value) -> Option<u32> {
    let number = match value {
        Value::Number(number) => number.as_u64()?,
        // Some gateways serialize limits as decimal strings.
        Value::String(text) => text.trim().parse::<u64>().ok()?,
        _ => return None,
    };
    (number > 0).then(|| u32::try_from(number).unwrap_or(u32::MAX))
}

fn first_positive(entry: &Value, pointers: &[&str]) -> Option<u32> {
    pointers
        .iter()
        .find_map(|pointer| entry.pointer(pointer).and_then(positive_u32))
}

fn string_list_contains(value: &Value, wanted: &[&str]) -> Option<bool> {
    let list = value.as_array()?;
    Some(list.iter().filter_map(Value::as_str).any(|item| {
        wanted
            .iter()
            .any(|candidate| item.eq_ignore_ascii_case(candidate))
    }))
}

/// Read one entry of an OpenAI-compatible model listing.
fn openai_entry(entry: &Value) -> Option<DiscoveredModel> {
    let id = entry
        .get("id")
        .or_else(|| entry.get("name"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.len() <= MAX_MODEL_ID_BYTES)?;
    // In order: OpenRouter (`context_length`, `top_provider.context_length`),
    // Groq and others (`context_window`), vLLM and Glyd (`max_model_len`),
    // llama.cpp (`meta.n_ctx_train`, the training window), and assorted
    // gateways.
    let context_window = first_positive(
        entry,
        &[
            "/context_length",
            "/context_window",
            "/max_model_len",
            "/max_context_length",
            "/n_ctx",
            "/top_provider/context_length",
            "/meta/n_ctx",
            "/meta/n_ctx_train",
            "/limits/context_tokens",
            "/inputTokenLimit",
        ],
    );
    let max_output_tokens = first_positive(
        entry,
        &[
            "/max_output_tokens",
            "/max_completion_tokens",
            "/top_provider/max_completion_tokens",
            "/limits/max_output_tokens",
            "/outputTokenLimit",
        ],
    );
    // OpenRouter lists the request parameters a model accepts; Ollama-style
    // gateways list `capabilities`.
    let parameters = &entry["supported_parameters"];
    let capabilities = &entry["capabilities"];
    let tool_calls = string_list_contains(parameters, &["tools"])
        .or_else(|| string_list_contains(capabilities, &["tools", "tool_calls"]));
    let json_schema_output = string_list_contains(parameters, &["structured_outputs"])
        .or_else(|| string_list_contains(&entry["reply_forms"], &["json_schema"]));
    let reasoning_content = string_list_contains(parameters, &["reasoning", "include_reasoning"])
        .or_else(|| string_list_contains(capabilities, &["thinking", "reasoning"]));
    let vision = string_list_contains(&entry["architecture"]["input_modalities"], &["image"])
        .or_else(|| string_list_contains(capabilities, &["vision"]));
    // A listing that prices cache writes says the model caches only what
    // the request marks (explicit breakpoints); automatic caches price only
    // the reads.
    let prompt_caching = entry["pricing"]
        .get("input_cache_write")
        .map(price_is_positive);
    // `reasoning` is the unified `reasoning: {effort}` object; a bare
    // `reasoning_effort` is the OpenAI chat-completions field.
    let reasoning_effort = if string_list_contains(parameters, &["reasoning"]) == Some(true) {
        Some(ReasoningEffortParameter::Reasoning)
    } else if string_list_contains(parameters, &["reasoning_effort"]) == Some(true) {
        Some(ReasoningEffortParameter::ReasoningEffort)
    } else {
        None
    };
    Some(DiscoveredModel {
        id: id.to_string(),
        context_window,
        max_output_tokens,
        tool_calls,
        json_schema_output,
        vision,
        reasoning_content,
        prompt_caching,
        reasoning_effort,
    })
}

/// A listed price (number or decimal string) above zero.
fn price_is_positive(value: &Value) -> bool {
    match value {
        Value::Number(number) => number.as_f64().is_some_and(|price| price > 0.0),
        Value::String(text) => text.trim().parse::<f64>().is_ok_and(|price| price > 0.0),
        _ => false,
    }
}

/// Parse the body of `GET {base}/models`.
///
/// Accepts the OpenAI envelope (`{"data": [...]}`), a `{"models": [...]}`
/// envelope and a bare array. Entries without a usable identifier are
/// skipped; a body with none of these shapes is a protocol error.
pub(crate) fn parse_openai_models(body: &Value) -> Result<Vec<DiscoveredModel>, ConnectorError> {
    let entries = body
        .get("data")
        .and_then(Value::as_array)
        .or_else(|| body.get("models").and_then(Value::as_array))
        .or_else(|| body.as_array())
        .ok_or_else(|| {
            ConnectorError::ProtocolError("model listing is not a list of models".into())
        })?;
    Ok(entries
        .iter()
        .take(MAX_MODELS)
        .filter_map(openai_entry)
        .collect())
}

/// Model names from Ollama's `GET /api/tags`.
pub(crate) fn parse_ollama_tags(body: &Value) -> Result<Vec<String>, ConnectorError> {
    let models = body["models"].as_array().ok_or_else(|| {
        ConnectorError::ProtocolError("Ollama model listing has no models array".into())
    })?;
    Ok(models
        .iter()
        .take(MAX_MODELS)
        .filter_map(|model| {
            model
                .get("name")
                .or_else(|| model.get("model"))
                .and_then(Value::as_str)
        })
        .filter(|name| !name.is_empty() && name.len() <= MAX_MODEL_ID_BYTES)
        .map(str::to_string)
        .collect())
}

/// Read Ollama's `POST /api/show` reply for one model.
///
/// The context window is, in order of preference: the `num_ctx` parameter
/// the model was created with (what the runner will actually use), then the
/// architecture's `*.context_length` from `model_info` (the most the model
/// can take). `capabilities` (`tools`, `vision`, `thinking`) is read where
/// the server reports it.
pub(crate) fn parse_ollama_show(id: &str, body: &Value) -> DiscoveredModel {
    let parameter_num_ctx = body["parameters"].as_str().and_then(|parameters| {
        parameters.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("num_ctx"))
                .then(|| words.next()?.parse::<u32>().ok())
                .flatten()
                .filter(|value| *value > 0)
        })
    });
    let architecture_context = body["model_info"].as_object().and_then(|info| {
        info.iter()
            .filter(|(key, _)| key.ends_with(".context_length"))
            .find_map(|(_, value)| positive_u32(value))
    });
    let capabilities = &body["capabilities"];
    DiscoveredModel {
        id: id.to_string(),
        context_window: parameter_num_ctx
            .or_else(|| body.get("context_length").and_then(positive_u32))
            .or(architecture_context),
        max_output_tokens: None,
        tool_calls: string_list_contains(capabilities, &["tools"]),
        json_schema_output: None,
        vision: string_list_contains(capabilities, &["vision"]),
        reasoning_content: string_list_contains(capabilities, &["thinking"]),
        prompt_caching: None,
        reasoning_effort: None,
    }
}

/// llama.cpp's `GET /props`: the context the server was actually started
/// with, which can be smaller than the model's training window.
pub(crate) fn parse_llamacpp_props(body: &Value) -> Option<u32> {
    first_positive(body, &["/default_generation_settings/n_ctx", "/n_ctx"])
}
