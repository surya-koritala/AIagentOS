//! Agent Connector — manages LLM provider connections and sessions.
//!
//! Provides provider registration, session creation, failover, and
//! unavailability detection.
//!
//! ## Hardening: failover, retry/backoff
//!
//! The send path ([`AgentConnectorImpl::send_with_failover`]) is the
//! load-bearing entry point for resilient LLM calls:
//!
//! * **Retry with bounded exponential backoff** — transient errors (provider
//!   unavailable, connection/stream failures) are retried up to
//!   [`RetryPolicy::max_attempts`] with exponentially growing delays capped at
//!   [`RetryPolicy::max_backoff`]. *Permanent* errors (protocol/auth) are
//!   surfaced immediately and never retried (see [`is_transient`]).
//! * **Failover** — once retries against the primary are exhausted, the next
//!   registered backup provider is tried (also with retry). Provider ordering
//!   is preserved: the explicit `set_backup` chain is followed in order.
//!
//! Backoff is driven through an injectable [`Clock`] so tests stay fast and
//! deterministic — production uses [`TokioClock`] (real `tokio::time::sleep`),
//! tests use a no-op clock.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::{AgentId, ConnectorError, ProviderId};

/// Classify a connector error as transient (worth retrying) or permanent.
///
/// Permanent errors are protocol-level failures — malformed requests, auth
/// rejections, unsupported models — which will deterministically fail again on
/// retry. Everything else (unavailability, dropped connections, stream resets)
/// is treated as transient.
pub fn is_transient(err: &ConnectorError) -> bool {
    match err {
        ConnectorError::ProviderUnavailable(_)
        | ConnectorError::ConnectionFailed(_)
        | ConnectorError::StreamError(_)
        | ConnectorError::RateLimited(_)
        | ConnectorError::ServiceUnavailable(_)
        | ConnectorError::Timeout(_) => true,
        // Protocol errors include auth / bad-request style failures that will
        // not succeed on retry.
        ConnectorError::ProtocolError(_)
        | ConnectorError::PartialStream(_)
        | ConnectorError::Authentication(_)
        | ConnectorError::Authorization(_)
        | ConnectorError::InvalidRequest(_)
        | ConnectorError::ToolIncompatiblePrimary(_)
        | ConnectorError::ContentFiltered(_)
        | ConnectorError::Cancelled(_) => false,
    }
}

/// Abstracts the passage of time so backoff can be tested without real sleeps.
#[async_trait::async_trait]
pub trait Clock: Send + Sync {
    async fn sleep(&self, dur: Duration);
}

/// Production clock backed by `tokio::time::sleep`.
#[derive(Debug, Default, Clone)]
pub struct TokioClock;

#[async_trait::async_trait]
impl Clock for TokioClock {
    async fn sleep(&self, dur: Duration) {
        tokio::time::sleep(dur).await;
    }
}

/// Configuration for retry-with-backoff behavior on the send path.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Maximum number of attempts *per provider* (must be >= 1).
    pub max_attempts: u32,
    /// Base backoff applied before the first retry; doubles each attempt.
    pub base_backoff: Duration,
    /// Upper bound on any single backoff delay.
    pub max_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(5),
        }
    }
}

impl RetryPolicy {
    /// Backoff delay before the retry following `attempt` (the 0-indexed
    /// attempt that just failed): `2^attempt * base`, clamped to `max_backoff`.
    pub fn backoff_for(&self, attempt: u32) -> Duration {
        // Saturating shift so a large attempt count cannot overflow.
        let factor = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
        let millis = (self.base_backoff.as_millis() as u64).saturating_mul(factor);
        Duration::from_millis(millis).min(self.max_backoff)
    }
}

/// Type of LLM provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderType {
    Cloud,
    Local,
}

/// Provider features that have an adapter implementation and qualification
/// evidence. Defaults are deliberately conservative for third-party adapters.
///
/// The value an adapter returns from
/// [`LlmProviderAdapter::capabilities`] describes the model that adapter is
/// configured to serve; [`ModelInfo`] carries the same structure per model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderCapabilities {
    pub native_streaming: bool,
    pub tool_calls: bool,
    pub parallel_tool_calls: bool,
    pub vision: bool,
    pub audio: bool,
    pub prompt_cancellation: bool,
    pub model_discovery: bool,
    /// Operator-facing API family/version such as `openai-v1`.
    pub api_family: String,
    /// Regions in which the adapter guarantees processing. Empty means no
    /// data-residency guarantee is being made.
    pub data_regions: Vec<String>,
    /// Total tokens (prompt plus completion) the model accepts, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    /// Largest completion the model can produce, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    /// The provider can be told to call a specific tool (`tool_choice`).
    #[serde(skip_serializing_if = "is_false")]
    pub forced_tool_choice: bool,
    /// The provider can hold a reply to a caller-supplied JSON schema
    /// (structured or constrained output).
    #[serde(skip_serializing_if = "is_false")]
    pub json_schema_output: bool,
    /// The model may emit reasoning, either in a separate `reasoning_content`
    /// field or inline as `<think>` blocks.
    #[serde(skip_serializing_if = "is_false")]
    pub reasoning_content: bool,
    /// The provider honours explicit prompt-cache breakpoints
    /// (`cache_control` on content blocks). Providers that cache
    /// automatically, or not at all, leave this off: no breakpoint is sent.
    #[serde(skip_serializing_if = "is_false")]
    pub prompt_caching: bool,
    /// How the model accepts a reasoning-effort setting, if it does.
    #[serde(skip_serializing_if = "ReasoningEffortParameter::is_none")]
    pub reasoning_effort: ReasoningEffortParameter,
}

/// How much a model should reason before it answers. `None` where an
/// [`Option`] of it is used means the provider's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    /// Least reasoning.
    Low,
    /// Moderate reasoning.
    Medium,
    /// Most reasoning.
    High,
}

impl ReasoningEffort {
    /// The wire and configuration spelling: `low`, `medium` or `high`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl std::fmt::Display for ReasoningEffort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ReasoningEffort {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            other => Err(format!(
                "invalid reasoning effort '{other}' (expected low, medium or high)"
            )),
        }
    }
}

/// The request parameter through which a model takes a
/// [`ReasoningEffort`]. This describes a protocol shape, not a vendor: the
/// connector resolves it from the serving model's capabilities and the
/// adapter writes whichever form it is given.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffortParameter {
    /// The model takes no effort setting; one asked for is not sent.
    #[default]
    None,
    /// A top-level `reasoning_effort` string (OpenAI chat-completions form).
    ReasoningEffort,
    /// A `reasoning: {"effort": ...}` object (unified gateway form).
    Reasoning,
    /// The adapter's own native protocol field.
    Native,
}

impl ReasoningEffortParameter {
    /// True for [`Self::None`].
    pub fn is_none(&self) -> bool {
        *self == Self::None
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Default for ProviderCapabilities {
    fn default() -> Self {
        Self {
            native_streaming: false,
            tool_calls: false,
            parallel_tool_calls: false,
            vision: false,
            audio: false,
            prompt_cancellation: false,
            model_discovery: false,
            api_family: "custom".into(),
            data_regions: Vec::new(),
            context_window: None,
            max_output_tokens: None,
            forced_tool_choice: false,
            json_schema_output: false,
            reasoning_content: false,
            prompt_caching: false,
            reasoning_effort: ReasoningEffortParameter::None,
        }
    }
}

/// Where a [`ModelInfo`] came from, in decreasing order of authority for the
/// values an operator did not set: configuration always wins over discovery,
/// and discovery over adapter defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModelSource {
    /// Reported by the provider's model-listing endpoint.
    Discovered,
    /// At least one value was set explicitly by the operator.
    Configured,
    /// Nothing was discovered or configured; adapter defaults apply.
    #[default]
    Default,
}

/// Capabilities of one model as served by one provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelInfo {
    /// Model identifier as the provider names it.
    pub id: String,
    /// Total tokens the model accepts, when known. Mirrors
    /// `capabilities.context_window`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    /// Effective capabilities of this model.
    #[serde(default)]
    pub capabilities: ProviderCapabilities,
    /// Origin of the values above.
    #[serde(default)]
    pub source: ModelSource,
}

impl ModelInfo {
    /// Build model information from a capability set.
    pub fn new(
        id: impl Into<String>,
        capabilities: ProviderCapabilities,
        source: ModelSource,
    ) -> Self {
        Self {
            id: id.into(),
            context_window: capabilities.context_window,
            capabilities,
            source,
        }
    }

    /// Record a context window on both the model and its capability set.
    pub fn set_context_window(&mut self, context_window: Option<u32>) {
        self.context_window = context_window;
        self.capabilities.context_window = context_window;
    }
}

/// Operator-supplied capability values for the configured model.
///
/// Every field is optional; a field that is set replaces whatever the adapter
/// assumed or discovered. Use these when a server misreports a model or does
/// not expose a model listing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CapabilityOverrides {
    /// Total tokens the model accepts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_window: Option<u32>,
    /// Largest completion the model can produce.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u32>,
    /// Whether the model emits native tool calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<bool>,
    /// Whether the server can hold replies to a JSON schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_schema_output: Option<bool>,
    /// Whether a specific tool call can be forced.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forced_tool_choice: Option<bool>,
    /// Whether the model reads images.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vision: Option<bool>,
    /// Whether the model emits reasoning content.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<bool>,
    /// Whether the provider honours explicit prompt-cache breakpoints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_caching: Option<bool>,
    /// How the model takes a reasoning-effort setting (`none`,
    /// `reasoning_effort`, `reasoning` or `native`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffortParameter>,
}

impl CapabilityOverrides {
    /// True when no value is overridden.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Reject values that cannot describe a real model.
    pub fn validate(&self) -> Result<(), String> {
        if self.context_window == Some(0) {
            return Err("context_window must be greater than zero when set".into());
        }
        if self.max_output_tokens == Some(0) {
            return Err("max_output_tokens must be greater than zero when set".into());
        }
        Ok(())
    }

    /// Apply the overrides to `info`. Set fields always replace the existing
    /// value, and the model is then marked [`ModelSource::Configured`].
    pub fn apply(&self, info: &mut ModelInfo) {
        if self.is_empty() {
            return;
        }
        if let Some(context_window) = self.context_window {
            info.set_context_window(Some(context_window));
        }
        if let Some(max_output_tokens) = self.max_output_tokens {
            info.capabilities.max_output_tokens = Some(max_output_tokens);
        }
        if let Some(tool_calls) = self.tool_calls {
            info.capabilities.tool_calls = tool_calls;
            if !tool_calls {
                info.capabilities.parallel_tool_calls = false;
                info.capabilities.forced_tool_choice = false;
            }
        }
        if let Some(json_schema_output) = self.json_schema_output {
            info.capabilities.json_schema_output = json_schema_output;
        }
        if let Some(forced_tool_choice) = self.forced_tool_choice {
            info.capabilities.forced_tool_choice = forced_tool_choice;
        }
        if let Some(vision) = self.vision {
            info.capabilities.vision = vision;
        }
        if let Some(reasoning_content) = self.reasoning_content {
            info.capabilities.reasoning_content = reasoning_content;
        }
        if let Some(prompt_caching) = self.prompt_caching {
            info.capabilities.prompt_caching = prompt_caching;
        }
        if let Some(reasoning_effort) = self.reasoning_effort {
            info.capabilities.reasoning_effort = reasoning_effort;
        }
        info.source = ModelSource::Configured;
    }
}

/// How tool definitions reach the model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolMode {
    /// Choose from the model's capabilities: native tool calls when
    /// supported, otherwise constrained JSON output when supported, otherwise
    /// the plaintext prompt.
    #[default]
    Auto,
    /// Always send native tool definitions.
    Native,
    /// Always request a JSON-schema-constrained reply.
    JsonSchema,
    /// Always describe the tools in the prompt and parse plaintext calls.
    Prompt,
}

/// The mechanism that carried tool definitions for one provider call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolCallTier {
    /// Native structured tool calls.
    Native,
    /// A reply constrained to a JSON schema of "final answer or one tool call".
    JsonSchema,
    /// Tools described in the prompt; calls recovered from plaintext.
    Prompt,
}

impl ToolCallTier {
    /// Pick the tier for a model under an operator's [`ToolMode`].
    pub fn select(mode: ToolMode, capabilities: &ProviderCapabilities) -> Self {
        match mode {
            ToolMode::Native => Self::Native,
            ToolMode::JsonSchema => Self::JsonSchema,
            ToolMode::Prompt => Self::Prompt,
            ToolMode::Auto if capabilities.tool_calls => Self::Native,
            ToolMode::Auto if capabilities.json_schema_output => Self::JsonSchema,
            ToolMode::Auto => Self::Prompt,
        }
    }

    fn degraded_default() -> Self {
        Self::Prompt
    }
}

/// Default assumed average bytes per token when a model's context window is
/// converted into the kernel's byte-based context budget.
pub const DEFAULT_CONTEXT_BYTES_PER_TOKEN: u32 = 3;

/// Per-provider settings for how a request is shaped for the model: how
/// tools are offered and how its context window is budgeted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProviderToolSettings {
    /// Tool-calling tier selection.
    pub tool_mode: ToolMode,
    /// Soft limit on tool definitions sent per request; 0 means no limit.
    pub max_offered_tools: usize,
    /// Tools kept first when the limit applies.
    pub core_tools: Vec<String>,
    /// Assumed average bytes per token, used to express a model's context
    /// window (tokens) in the unit the executor budgets in (serialized
    /// bytes, an upper bound of one token per byte). 1 can never overrun the
    /// window but leaves most of it unused; 0 is treated as 1.
    pub context_bytes_per_token: u32,
}

impl Default for ProviderToolSettings {
    fn default() -> Self {
        Self {
            tool_mode: ToolMode::default(),
            max_offered_tools: 0,
            core_tools: Vec::new(),
            context_bytes_per_token: DEFAULT_CONTEXT_BYTES_PER_TOKEN,
        }
    }
}

/// A JSON value that keeps object members in the order they were written.
///
/// `serde_json::Value` sorts object keys. Constrained decoders emit a
/// reply's properties in the order the schema declares them, so a schema
/// sent to a provider has to keep the order its author chose.
#[derive(Debug, Clone, PartialEq)]
pub enum OrderedJson {
    /// `null`.
    Null,
    /// A boolean.
    Bool(bool),
    /// A number.
    Number(serde_json::Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<OrderedJson>),
    /// An object, members in written order.
    Object(Vec<(String, OrderedJson)>),
}

impl OrderedJson {
    /// Parse JSON text, keeping member order.
    pub fn parse(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// The same value with sorted keys.
    pub fn to_value(&self) -> serde_json::Value {
        match self {
            Self::Null => serde_json::Value::Null,
            Self::Bool(value) => serde_json::Value::Bool(*value),
            Self::Number(value) => serde_json::Value::Number(value.clone()),
            Self::String(value) => serde_json::Value::String(value.clone()),
            Self::Array(items) => {
                serde_json::Value::Array(items.iter().map(Self::to_value).collect())
            }
            Self::Object(members) => serde_json::Value::Object(
                members
                    .iter()
                    .map(|(key, value)| (key.clone(), value.to_value()))
                    .collect(),
            ),
        }
    }

    /// Remove every object member named in `keywords`, at any depth, except
    /// inside a `properties` map (where the names are property names, not
    /// keywords). Returns how many members were removed.
    fn strip_keywords(&mut self, keywords: &[&str]) -> usize {
        match self {
            Self::Array(items) => items
                .iter_mut()
                .map(|item| item.strip_keywords(keywords))
                .sum(),
            Self::Object(members) => {
                let before = members.len();
                members.retain(|(key, _)| !keywords.contains(&key.as_str()));
                let mut removed = before - members.len();
                for (key, value) in members.iter_mut() {
                    if key == "properties" {
                        if let Self::Object(properties) = value {
                            removed += properties
                                .iter_mut()
                                .map(|(_, schema)| schema.strip_keywords(keywords))
                                .sum::<usize>();
                        }
                    } else {
                        removed += value.strip_keywords(keywords);
                    }
                }
                removed
            }
            _ => 0,
        }
    }
}

impl Serialize for OrderedJson {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(value) => value.serialize(serializer),
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(items) => {
                let mut sequence = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    sequence.serialize_element(item)?;
                }
                sequence.end()
            }
            Self::Object(members) => {
                let mut map = serializer.serialize_map(Some(members.len()))?;
                for (key, value) in members {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for OrderedJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = OrderedJson;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }
            fn visit_unit<E>(self) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Null)
            }
            fn visit_bool<E>(self, value: bool) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Bool(value))
            }
            fn visit_i64<E>(self, value: i64) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Number(value.into()))
            }
            fn visit_u64<E>(self, value: u64) -> Result<OrderedJson, E> {
                Ok(OrderedJson::Number(value.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<OrderedJson, E> {
                serde_json::Number::from_f64(value)
                    .map(OrderedJson::Number)
                    .ok_or_else(|| E::custom("a JSON number must be finite"))
            }
            fn visit_str<E>(self, value: &str) -> Result<OrderedJson, E> {
                Ok(OrderedJson::String(value.to_string()))
            }
            fn visit_string<E>(self, value: String) -> Result<OrderedJson, E> {
                Ok(OrderedJson::String(value))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<OrderedJson, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = sequence.next_element()? {
                    items.push(item);
                }
                Ok(OrderedJson::Array(items))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<OrderedJson, A::Error> {
                let mut members = Vec::new();
                while let Some(entry) = map.next_entry::<String, OrderedJson>()? {
                    members.push(entry);
                }
                Ok(OrderedJson::Object(members))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

/// Schema keywords that bound a count or a length. Some constrained-output
/// dialects reject them; see [`StructuredOutput::without_bounds`].
pub const SCHEMA_BOUND_KEYWORDS: &[&str] = &[
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "minProperties",
    "maxProperties",
];

/// A JSON schema the provider is asked to hold a reply to.
#[derive(Debug, Clone, PartialEq)]
pub struct StructuredOutput {
    /// Schema name sent to the provider.
    pub name: String,
    /// The JSON schema itself (keys sorted).
    pub schema: serde_json::Value,
    /// The same schema with its properties in the order the reply should be
    /// written. Adapters send this form when it is present, because
    /// constrained decoders emit properties in schema order.
    pub ordered: Option<OrderedJson>,
    /// The schema keeps to the strict dialect: every object lists all of its
    /// properties as required and allows no others. Adapters whose API has a
    /// strict switch turn it on.
    pub strict: bool,
}

impl StructuredOutput {
    /// A schema with no declared property order, not marked strict.
    pub fn new(name: impl Into<String>, schema: serde_json::Value) -> Self {
        Self {
            name: name.into(),
            schema,
            ordered: None,
            strict: false,
        }
    }

    /// A schema from JSON text, keeping the order its properties are written
    /// in. It is marked strict when it keeps to the strict dialect.
    pub fn from_ordered_text(
        name: impl Into<String>,
        schema_text: &str,
    ) -> Result<Self, serde_json::Error> {
        let ordered = OrderedJson::parse(schema_text)?;
        let schema = ordered.to_value();
        Ok(Self {
            name: name.into(),
            strict: schema_is_strict(&schema),
            schema,
            ordered: Some(ordered),
        })
    }

    /// The schema as it is sent: ordered when an order was declared.
    pub fn wire_schema(&self) -> WireSchema<'_> {
        WireSchema(self)
    }

    /// The same schema without count and length bounds
    /// ([`SCHEMA_BOUND_KEYWORDS`]), and how many were removed. For a provider
    /// whose constrained-output dialect rejects them; the caller must then
    /// check those bounds on the reply itself.
    pub fn without_bounds(&self) -> (Self, usize) {
        let mut ordered = self
            .ordered
            .clone()
            .or_else(|| serde_json::from_value(self.schema.clone()).ok())
            .unwrap_or(OrderedJson::Null);
        let removed = ordered.strip_keywords(SCHEMA_BOUND_KEYWORDS);
        (
            Self {
                name: self.name.clone(),
                schema: ordered.to_value(),
                ordered: self.ordered.is_some().then_some(ordered),
                strict: self.strict,
            },
            removed,
        )
    }
}

/// Serializes a [`StructuredOutput`]'s schema in its declared order.
pub struct WireSchema<'a>(&'a StructuredOutput);

impl Serialize for WireSchema<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.0.ordered {
            Some(ordered) => ordered.serialize(serializer),
            None => self.0.schema.serialize(serializer),
        }
    }
}

/// Whether `schema` keeps to the strict structured-output dialect: every
/// object schema sets `additionalProperties` to false and requires each of
/// its properties.
pub fn schema_is_strict(schema: &serde_json::Value) -> bool {
    match schema {
        serde_json::Value::Array(items) => items.iter().all(schema_is_strict),
        serde_json::Value::Object(map) => {
            if let Some(properties) = map.get("properties").and_then(|value| value.as_object()) {
                if map.get("additionalProperties") != Some(&serde_json::Value::Bool(false)) {
                    return false;
                }
                let required: Vec<&str> = map
                    .get("required")
                    .and_then(|value| value.as_array())
                    .map(|names| names.iter().filter_map(|name| name.as_str()).collect())
                    .unwrap_or_default();
                if !properties
                    .keys()
                    .all(|key| required.contains(&key.as_str()))
                {
                    return false;
                }
                if !properties.values().all(schema_is_strict) {
                    return false;
                }
            }
            map.iter()
                .filter(|(key, _)| key.as_str() != "properties")
                .all(|(_, value)| schema_is_strict(value))
        }
        _ => true,
    }
}

/// Result of fitting a configured context budget to a model's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextBudgetClamp {
    /// The budget to use, in the executor's budget unit.
    pub budget: u32,
    /// The budget that was configured (0 means unbounded).
    pub configured: u32,
    /// The model's context window, in tokens.
    pub context_window: u32,
    /// Tokens of the window left for the prompt after the completion
    /// allowance.
    pub prompt_tokens: u32,
}

/// Fit a configured prompt budget inside a model's context window.
///
/// `configured` is the agent's context budget (0 = unbounded). The executor
/// measures prompts by serialized bytes, counting each byte as one token, so
/// the budget is in that unit. `output_reserve` is the completion allowance,
/// in tokens, that must also fit in the window; at most half the window is
/// reserved so a small model keeps a usable prompt. `bytes_per_token`
/// converts the remaining prompt tokens into the budget unit (0 is treated
/// as 1). Returns `None` when the window is unknown or the configured budget
/// already fits, and the clamped budget otherwise.
pub fn clamp_context_budget(
    configured: u32,
    context_window: Option<u32>,
    output_reserve: u32,
    bytes_per_token: u32,
) -> Option<ContextBudgetClamp> {
    let context_window = context_window.filter(|window| *window > 0)?;
    let reserve = output_reserve.min(context_window / 2);
    let prompt_tokens = context_window.saturating_sub(reserve).max(1);
    let usable = prompt_tokens.saturating_mul(bytes_per_token.max(1));
    if configured != 0 && configured <= usable {
        return None;
    }
    Some(ContextBudgetClamp {
        budget: usable,
        configured,
        context_window,
        prompt_tokens,
    })
}

/// Fail-closed routing controls for provider failover.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolIncompatiblePrimaryPolicy {
    /// Keep compatibility through the governed plaintext shim and report it.
    #[default]
    DegradedShim,
    /// Refuse before sending a prompt or attempting a backup.
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderToolDegradation {
    pub provider_id: ProviderId,
    pub model_id: String,
    pub dropped_tool_count: u32,
    /// Which fallback carried the tools. Records written before tiers existed
    /// were always the plaintext prompt.
    #[serde(default = "ToolCallTier::degraded_default")]
    pub tier: ToolCallTier,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRoutingPolicy {
    /// Required processing region. A provider with no region declaration is
    /// incompatible when this is set.
    pub required_region: Option<String>,
    /// Local prompts do not fail over to cloud providers unless explicitly
    /// allowed by an operator.
    pub allow_local_to_cloud: bool,
    #[serde(default)]
    pub tool_incompatible_primary: ToolIncompatiblePrimaryPolicy,
}

/// Information about a registered provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub id: ProviderId,
    pub name: String,
    pub provider_type: ProviderType,
    pub available: bool,
    #[serde(default)]
    pub circuit_open: bool,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub capabilities: ProviderCapabilities,
    #[serde(default)]
    pub routing_policy: ProviderRoutingPolicy,
}

/// A standard message format for LLM communication.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StandardMessage {
    pub role: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    /// Opaque native assistant parts required to replay a provider conversation.
    /// This state is durable and belongs to the exact provider and model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_metadata: Option<ProviderMessageMetadata>,
    /// Images that belong to this message (a screenshot returned by a tool,
    /// an image a user attached). Each is a reference to a blob in the
    /// kernel's attachment store, so a persisted conversation holds digests,
    /// not image bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<ImagePart>,
}

/// One image attached to a [`StandardMessage`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImagePart {
    /// MIME type (`image/png`, `image/jpeg`, `image/webp`, `image/gif`).
    pub media_type: String,
    /// `sha256:<hex>` of the image bytes in the kernel's attachment store
    /// ([`crate::vision::AttachmentStore`]).
    pub data_ref: String,
    /// The image bytes, base64. The connector fills this in immediately
    /// before a request to a model that accepts images and it is never
    /// serialised, so it reaches neither the conversation store nor a log.
    #[serde(skip)]
    pub data: Option<Arc<str>>,
}

impl ImagePart {
    /// A reference to a stored image.
    pub fn reference(media_type: impl Into<String>, data_ref: impl Into<String>) -> Self {
        Self {
            media_type: media_type.into(),
            data_ref: data_ref.into(),
            data: None,
        }
    }

    /// The image as a `data:` URL, when its bytes were resolved.
    pub fn data_url(&self) -> Option<String> {
        self.data
            .as_deref()
            .map(|data| format!("data:{};base64,{data}", self.media_type))
    }
}

/// Bounded provider replay state. It grants no tool authority and must never be
/// treated as an instruction, credential, or executable tool result.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(try_from = "ProviderMessageMetadataWire")]
pub struct ProviderMessageMetadata {
    provider_id: ProviderId,
    model_id: String,
    payload: serde_json::Value,
}

impl std::fmt::Debug for ProviderMessageMetadata {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderMessageMetadata")
            .field("provider_id", &self.provider_id)
            .field("model_id", &self.model_id)
            .field("payload", &"<opaque>")
            .finish()
    }
}

#[derive(Deserialize)]
struct ProviderMessageMetadataWire {
    provider_id: ProviderId,
    model_id: String,
    payload: serde_json::Value,
}

impl ProviderMessageMetadata {
    pub const MAX_BYTES: usize = 256 * 1024;

    pub fn new(
        provider_id: ProviderId,
        model_id: String,
        payload: serde_json::Value,
    ) -> Result<Self, ConnectorError> {
        let valid_id =
            |id: &str| !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control);
        if !valid_id(&provider_id)
            || !valid_id(&model_id)
            || !payload.is_object()
            || serde_json::to_vec(&payload).map_or(true, |bytes| bytes.len() > Self::MAX_BYTES)
        {
            return Err(ConnectorError::ProtocolError(
                "invalid or oversized provider replay metadata".into(),
            ));
        }
        Ok(Self {
            provider_id,
            model_id,
            payload,
        })
    }

    pub fn provider_id(&self) -> &str {
        &self.provider_id
    }
    pub fn model_id(&self) -> &str {
        &self.model_id
    }
    pub fn payload(&self) -> &serde_json::Value {
        &self.payload
    }
}

impl TryFrom<ProviderMessageMetadataWire> for ProviderMessageMetadata {
    type Error = ConnectorError;

    fn try_from(value: ProviderMessageMetadataWire) -> Result<Self, Self::Error> {
        Self::new(value.provider_id, value.model_id, value.payload)
    }
}

/// Refuse routing durable native assistant state to a different provider/model.
/// Dropping this state silently would break the conversation's native protocol.
pub fn validate_provider_history(
    messages: &[StandardMessage],
    provider: &str,
    model: &str,
) -> Result<(), ConnectorError> {
    if messages
        .iter()
        .filter_map(|message| message.provider_metadata.as_ref())
        .any(|metadata| metadata.provider_id() != provider || metadata.model_id() != model)
    {
        return Err(ConnectorError::ProtocolError(
            "provider replay history is incompatible with the selected provider or model".into(),
        ));
    }
    Ok(())
}

impl StandardMessage {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: content.into(),
            tool_call_id: None,
            tool_calls: None,
            provider_metadata: None,
            attachments: Vec::new(),
        }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".into(),
            content: content.into(),
            tool_call_id: None,
            tool_calls: None,
            provider_metadata: None,
            attachments: Vec::new(),
        }
    }
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".into(),
            content: content.into(),
            tool_call_id: None,
            tool_calls: None,
            provider_metadata: None,
            attachments: Vec::new(),
        }
    }
    pub fn tool_result(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: "tool".into(),
            content: content.into(),
            tool_call_id: Some(tool_call_id.into()),
            tool_calls: None,
            provider_metadata: None,
            attachments: Vec::new(),
        }
    }
}

/// A tool call requested by the LLM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: serde_json::Value,
    /// Set when the provider returned arguments that were not a JSON object.
    /// `arguments` is then an empty object so the call can be replayed to any
    /// provider, and the executor answers the call with an explanatory tool
    /// result instead of dispatching it. Absent for every well-formed call, so
    /// existing serialized calls round-trip unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malformed: Option<MalformedToolArguments>,
}

/// The unparsed argument text of a tool call the model emitted incorrectly,
/// together with why it was rejected.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MalformedToolArguments {
    /// The argument text as the provider returned it, truncated to
    /// [`MalformedToolArguments::MAX_RAW_BYTES`].
    pub raw: String,
    /// Why the text is not a usable argument object.
    pub error: String,
}

impl MalformedToolArguments {
    /// Upper bound on retained raw argument text.
    pub const MAX_RAW_BYTES: usize = 4096;
}

impl ToolCall {
    /// Build a well-formed tool call.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        arguments: serde_json::Value,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            arguments,
            malformed: None,
        }
    }

    /// Build a tool call whose arguments could not be used. The executor
    /// reports `error` back to the model rather than failing the turn.
    pub fn malformed(
        id: impl Into<String>,
        name: impl Into<String>,
        raw: &str,
        error: impl Into<String>,
    ) -> Self {
        let mut end = raw.len().min(MalformedToolArguments::MAX_RAW_BYTES);
        while !raw.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            id: id.into(),
            name: name.into(),
            arguments: serde_json::Value::Object(serde_json::Map::new()),
            malformed: Some(MalformedToolArguments {
                raw: raw[..end].to_string(),
                error: error.into(),
            }),
        }
    }

    /// Decode provider argument text. Text that is not valid JSON, or is valid
    /// JSON but not an object, yields a call flagged
    /// [`malformed`](Self::malformed) instead of an error.
    pub fn from_raw_arguments(id: impl Into<String>, name: impl Into<String>, raw: &str) -> Self {
        match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(arguments) if arguments.is_object() => Self::new(id, name, arguments),
            Ok(_) => Self::malformed(id, name, raw, "arguments must be a JSON object"),
            Err(error) => Self::malformed(id, name, raw, format!("invalid JSON: {error}")),
        }
    }
}

/// A tool definition provided to the LLM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

/// Response from an LLM provider.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmUsage {
    /// Provider-reported prompt/input tokens.
    pub input_tokens: u32,
    /// Provider-reported completion/output tokens.
    pub output_tokens: u32,
    /// Input tokens read from the provider's prompt cache (a subset of
    /// input tokens when the provider reports it).
    pub cached_tokens: u32,
    /// True only when the provider response supplied usage fields.
    pub provider_reported: bool,
    /// Input tokens written to the provider's prompt cache (a subset of
    /// input tokens). Zero when the provider does not report it.
    #[serde(default)]
    pub cache_write_tokens: u32,
}

impl LlmUsage {
    pub fn reported(input_tokens: u32, output_tokens: u32, cached_tokens: u32) -> Self {
        Self {
            input_tokens,
            output_tokens,
            cached_tokens: cached_tokens.min(input_tokens),
            provider_reported: true,
            cache_write_tokens: 0,
        }
    }

    /// Record `tokens` written to the prompt cache, bounded by the input
    /// tokens the cache read did not already account for.
    pub fn with_cache_write(mut self, tokens: u32) -> Self {
        self.cache_write_tokens = tokens.min(self.input_tokens.saturating_sub(self.cached_tokens));
        self
    }

    pub fn total(self) -> u32 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmResponse {
    pub content: String,
    pub finish_reason: Option<String>,
    pub tokens_used: u32,
    /// Detailed provider usage. Older/custom adapters may leave this at the
    /// default; the executor records that the conservative fallback was used.
    #[serde(default)]
    pub usage: LlmUsage,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_metadata: Option<ProviderMessageMetadata>,
}

/// Provider-originated deltas forwarded to the executor's bounded stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderStreamEvent {
    TextDelta(String),
}

/// Cloneable bounded event sink that records whether output became visible.
///
/// The visibility bit lets retry/failover fail closed after a partial stream:
/// once a delta reached the caller, replaying the request could duplicate
/// content or side effects.
#[derive(Clone)]
pub struct ProviderEventSink {
    sender: tokio::sync::mpsc::Sender<ProviderStreamEvent>,
    emitted: Arc<std::sync::atomic::AtomicBool>,
    thinking_filter: Option<Arc<std::sync::Mutex<crate::function_calling::ThinkingStreamFilter>>>,
}

impl ProviderEventSink {
    pub fn new(sender: tokio::sync::mpsc::Sender<ProviderStreamEvent>) -> Self {
        Self {
            sender,
            emitted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            thinking_filter: None,
        }
    }

    /// Withhold leading `<think>` blocks from forwarded text deltas. Call
    /// [`finish`](Self::finish) once the stream ends to release held text.
    pub fn with_thinking_filter(mut self) -> Self {
        self.thinking_filter = Some(Arc::new(std::sync::Mutex::new(
            crate::function_calling::ThinkingStreamFilter::new(),
        )));
        self
    }

    pub async fn emit(&self, event: ProviderStreamEvent) {
        let event = match (&self.thinking_filter, event) {
            (Some(filter), ProviderStreamEvent::TextDelta(text)) => {
                let visible = filter
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(&text);
                if visible.is_empty() {
                    return;
                }
                ProviderStreamEvent::TextDelta(visible)
            }
            (_, event) => event,
        };
        self.forward(event).await;
    }

    /// Forward text the thinking filter was still holding at end of stream.
    pub async fn finish(&self) {
        let Some(filter) = &self.thinking_filter else {
            return;
        };
        let held = filter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .finish();
        if !held.is_empty() {
            self.forward(ProviderStreamEvent::TextDelta(held)).await;
        }
    }

    async fn forward(&self, event: ProviderStreamEvent) {
        if self.sender.send(event).await.is_ok() {
            self.emitted
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    pub fn has_emitted(&self) -> bool {
        self.emitted.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Per-call generation bounds supplied by the kernel.
///
/// This is deliberately separate from provider configuration: the execution
/// path can reduce an output allowance for an individual admitted request
/// without rebuilding the provider session. Custom adapters remain
/// source-compatible because [`LlmSession::send_with_options`] has a default
/// implementation, but adapters that need a hard output bound must override
/// that method and translate `max_output_tokens` to their provider's wire
/// format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LlmRequestOptions {
    /// Maximum number of new/completion tokens the provider may generate.
    /// `None` preserves the adapter's configured default.
    pub max_output_tokens: Option<u32>,
    /// Per-attempt wall-clock timeout. This remains effective across resilient
    /// retry and failover because it is forwarded to every fresh session.
    pub timeout: Option<Duration>,
    /// Requested reasoning effort; `None` keeps the provider's default.
    /// The connector drops it (with a debug log) for a model whose
    /// capabilities report no way to take it.
    pub reasoning_effort: Option<ReasoningEffort>,
    /// The parameter that carries [`reasoning_effort`](Self::reasoning_effort),
    /// resolved by the connector from the serving model's capabilities.
    /// Adapters write the effort only when this is not
    /// [`ReasoningEffortParameter::None`].
    pub reasoning_parameter: ReasoningEffortParameter,
    /// Ask for explicit prompt-cache breakpoints. The connector clears it
    /// for a model whose capabilities do not report
    /// [`prompt_caching`](ProviderCapabilities::prompt_caching), so an
    /// adapter that sees it set may send them.
    pub prompt_cache: bool,
}

impl LlmRequestOptions {
    /// These options as they apply to a model with `capabilities`: the
    /// effort is kept only when the model can take it, with the parameter
    /// that carries it, and cache breakpoints only when the provider honours
    /// them. What is dropped is logged at debug level.
    pub fn resolved_for(mut self, capabilities: &ProviderCapabilities) -> Self {
        self.reasoning_parameter = capabilities.reasoning_effort;
        if let Some(effort) = self.reasoning_effort {
            if capabilities.reasoning_effort.is_none() {
                tracing::debug!(
                    effort = effort.as_str(),
                    "the model reports no reasoning-effort setting; the requested effort is not sent"
                );
                self.reasoning_effort = None;
            }
        }
        if self.prompt_cache && !capabilities.prompt_caching {
            tracing::debug!(
                "the provider reports no explicit prompt caching; no cache breakpoints are sent"
            );
            self.prompt_cache = false;
        }
        self
    }
}

/// An LLM session for an agent.
#[async_trait::async_trait]
pub trait LlmSession: Send + Sync {
    async fn send(&self, messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError>;
    async fn send_with_tools(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError>;

    /// Send with kernel-supplied per-call generation bounds.
    ///
    /// The default preserves compatibility for external adapters. Production
    /// adapters should override this method before callers rely on a hard
    /// output-token ceiling.
    async fn send_with_options(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        _options: LlmRequestOptions,
    ) -> Result<LlmResponse, ConnectorError> {
        self.send_with_tools(messages, tools).await
    }

    /// Cancellation-aware non-streaming send. Hosted adapters inherit
    /// cancellation by dropping their request future. Local inference adapters
    /// should override this and observe the token inside their decode loop.
    async fn send_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        validate_provider_history(&messages, self.provider_id(), self.model_id())?;
        let provider_id = self.provider_id().clone();
        let send = self.send_with_options(messages, tools, options);
        tokio::pin!(send);
        match options.timeout {
            Some(timeout) => {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => {
                        Err(ConnectorError::cancelled(provider_id, None))
                    }
                    result = tokio::time::timeout(timeout, &mut send) => {
                        result.unwrap_or_else(|_| {
                            Err(ConnectorError::timeout(
                                provider_id,
                                format!("attempt exceeded {} ms", timeout.as_millis()),
                                None,
                            ))
                        })
                    }
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => {
                        Err(ConnectorError::cancelled(provider_id, None))
                    }
                    result = &mut send => result,
                }
            }
        }
    }

    /// Whether this session translates and enforces
    /// [`LlmRequestOptions::max_output_tokens`].
    ///
    /// The compatibility default is intentionally `false`: a kernel configured
    /// with a hard per-request output ceiling can fail closed instead of
    /// silently relying on an external adapter that ignores the option.
    fn enforces_max_output_tokens(&self) -> bool {
        false
    }

    fn provider_id(&self) -> &ProviderId;

    /// Concrete model/deployment used by this session. Adapters should
    /// override this whenever the provider exposes a stable model identifier;
    /// the fallback is explicit so accounting never invents a model name.
    fn model_id(&self) -> &str {
        "unspecified"
    }

    /// Provider/model-aware token estimate for an already-standardized prompt.
    /// Adapters with a real tokenizer should override this. `None` selects the
    /// runtime's documented conservative UTF-8 byte fallback.
    fn estimate_prompt_tokens(&self, _messages: &[StandardMessage]) -> Option<u32> {
        None
    }

    /// Actual provider and model that served the latest successful call.
    fn last_attribution(&self) -> Option<(ProviderId, String)> {
        None
    }

    /// Number of provider attempts used by the latest successful call.
    fn last_attempts(&self) -> Option<u32> {
        None
    }

    /// Native tool definitions omitted by the latest send under explicit policy.
    fn last_tool_degradation(&self) -> Option<ProviderToolDegradation> {
        None
    }

    /// Which tool-calling tier carried the tools of the latest successful
    /// send. `None` when no tools were offered or the session does not track
    /// it.
    fn last_tool_tier(&self) -> Option<ToolCallTier> {
        None
    }

    /// Effective capabilities of the model this session talks to, after
    /// discovery and operator overrides. `None` when the session has no
    /// per-model information.
    fn model_info(&self) -> Option<ModelInfo> {
        None
    }

    /// Send a tool-free request whose reply must conform to `output`.
    ///
    /// Adapters that report
    /// [`json_schema_output`](ProviderCapabilities::json_schema_output) must
    /// override this. The default refuses, so a misconfigured tier fails
    /// visibly instead of sending an unconstrained request.
    async fn send_structured(
        &self,
        _messages: Vec<StandardMessage>,
        _output: &StructuredOutput,
        _options: LlmRequestOptions,
        _cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        Err(ConnectorError::invalid_request(
            self.provider_id().clone(),
            "adapter does not implement JSON-schema constrained output",
            None,
        ))
    }

    /// The tool definitions this session will actually send out of `tools`,
    /// when a soft limit trims them (see
    /// [`ProviderToolSettings::max_offered_tools`]). `None` means all of
    /// them. The executor budgets context for the offered set only.
    fn offered_tool_definitions(&self, _tools: &[ToolDefinition]) -> Option<Vec<ToolDefinition>> {
        None
    }

    /// Additional serialized input introduced by the configured tool policy.
    /// The executor charges this before context/token admission.
    fn tool_prompt_overhead(&self, _tools: &[ToolDefinition]) -> u32 {
        0
    }

    fn validate_tool_policy(&self, _tools: &[ToolDefinition]) -> Result<(), ConnectorError> {
        Ok(())
    }

    /// Whether retry and failover are already managed inside this session.
    fn handles_retries(&self) -> bool {
        false
    }

    /// Worst-case number of provider attempts one logical send can start.
    fn max_provider_attempts(&self) -> u32 {
        1
    }

    /// Send with streaming support. Default falls back to non-streaming.
    async fn send_streaming(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        self.send_with_tools(messages, tools).await
    }

    /// Streaming counterpart to [`LlmSession::send_with_options`].
    ///
    /// Non-streaming adapters inherit the bounded send implementation. A
    /// streaming adapter must override this when its streaming wire request is
    /// built independently.
    async fn send_streaming_with_options(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
    ) -> Result<LlmResponse, ConnectorError> {
        self.send_with_options(messages, tools, options).await
    }

    /// Cancellation-aware streaming counterpart.
    async fn send_streaming_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        validate_provider_history(&messages, self.provider_id(), self.model_id())?;
        let provider_id = self.provider_id().clone();
        let send = self.send_streaming_with_options(messages, tools, options);
        tokio::pin!(send);
        match options.timeout {
            Some(timeout) => {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => {
                        Err(ConnectorError::cancelled(provider_id, None))
                    }
                    result = tokio::time::timeout(timeout, &mut send) => {
                        result.unwrap_or_else(|_| {
                            Err(ConnectorError::timeout(
                                provider_id,
                                format!("attempt exceeded {} ms", timeout.as_millis()),
                                None,
                            ))
                        })
                    }
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => {
                        Err(ConnectorError::cancelled(provider_id, None))
                    }
                    result = &mut send => result,
                }
            }
        }
    }

    /// Cancellation-aware streaming with a bounded delta sink.
    ///
    /// The compatibility default emits the completed response as one text
    /// delta. Native streaming adapters override this to publish finer-grained
    /// deltas while retaining the same terminal [`LlmResponse`].
    async fn send_streaming_events_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
        events: ProviderEventSink,
    ) -> Result<LlmResponse, ConnectorError> {
        let response = self
            .send_streaming_controlled(messages, tools, options, cancellation)
            .await?;
        if !response.content.is_empty() {
            events
                .emit(ProviderStreamEvent::TextDelta(response.content.clone()))
                .await;
        }
        Ok(response)
    }
}

/// An LLM provider adapter.
#[async_trait::async_trait]
pub trait LlmProviderAdapter: Send + Sync {
    fn id(&self) -> &ProviderId;
    fn name(&self) -> &str;
    fn provider_type(&self) -> ProviderType;
    async fn is_available(&self) -> bool;
    async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError>;
    /// Conservative HTTP/inference attempts one adapter session may start.
    /// Protocol negotiation retries must be reserved before provider I/O.
    fn max_provider_attempts(&self) -> u32 {
        1
    }
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities::default()
    }
    /// Models the provider reports, with whatever capabilities it exposes.
    ///
    /// The default is an empty list for adapters without a discovery
    /// endpoint. An error means discovery was attempted and failed; callers
    /// treat that as non-fatal and fall back to configured or default values.
    async fn list_models(&self) -> Result<Vec<ModelInfo>, ConnectorError> {
        Ok(Vec::new())
    }
    /// Operator-facing explanation of why the provider cannot be reached,
    /// when the adapter can tell (for example, a local server that is not
    /// running and how to start it). `None` when there is nothing to add.
    async fn unavailability_hint(&self) -> Option<String> {
        None
    }
    /// Effective information for `model_id`. Never fails: a model that was
    /// not discovered is described by the adapter's own capabilities.
    /// Whether this adapter translates [`StandardMessage::attachments`] into
    /// its provider's image content. The connector sends images only to
    /// adapters that do, and only for models whose capabilities report
    /// `vision`; everywhere else an attachment becomes a text note.
    fn sends_image_attachments(&self) -> bool {
        false
    }

    async fn model_info(&self, model_id: &str) -> ModelInfo {
        let capabilities = self.capabilities();
        if capabilities.model_discovery {
            if let Ok(models) = self.list_models().await {
                if let Some(model) = models.into_iter().find(|model| model.id == model_id) {
                    return model;
                }
            }
        }
        ModelInfo::new(model_id, capabilities, ModelSource::Default)
    }
    /// Translate standard messages to provider format and back (for testing round-trip).
    fn translate_to_provider(&self, msg: &StandardMessage) -> serde_json::Value;
    fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage>;
}

/// The Agent Connector trait.
#[async_trait::async_trait]
pub trait AgentConnector: Send + Sync {
    fn register_provider(&self, adapter: Arc<dyn LlmProviderAdapter>)
        -> Result<(), ConnectorError>;
    async fn connect(
        &self,
        agent_id: AgentId,
        provider_id: &ProviderId,
    ) -> Result<Box<dyn LlmSession>, ConnectorError>;
    fn list_providers(&self) -> Vec<ProviderInfo>;
}

/// Outcome of a resilient send: the response plus which provider served it.
#[derive(Debug, Clone)]
pub struct SendOutcome {
    pub response: LlmResponse,
    /// The provider that ultimately produced the response (may be a backup).
    pub served_by: ProviderId,
    /// Concrete provider model/deployment that produced the response.
    pub model_id: String,
    /// Total number of attempts made across all providers tried.
    pub attempts: u32,
    pub tool_degradation: Option<ProviderToolDegradation>,
}

struct DegradationSession {
    agent_id: Option<AgentId>,
    reported: std::sync::atomic::AtomicBool,
    latest: RwLock<Option<ProviderToolDegradation>>,
    /// Tier that carried the tools of the latest successful send.
    tier: RwLock<Option<ToolCallTier>>,
}

impl DegradationSession {
    fn new(agent_id: Option<AgentId>) -> Self {
        Self {
            agent_id,
            reported: std::sync::atomic::AtomicBool::new(false),
            latest: RwLock::new(None),
            tier: RwLock::new(None),
        }
    }

    fn tier(&self) -> Option<ToolCallTier> {
        *self
            .tier
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_tier(&self, tier: Option<ToolCallTier>) {
        *self
            .tier
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tier;
    }

    fn latest(&self) -> Option<ProviderToolDegradation> {
        self.latest
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Whether a send should use the streaming or non-streaming session method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendMode {
    NonStreaming,
    Streaming,
}

struct ProviderSend<'a> {
    messages: &'a [StandardMessage],
    tools: &'a [ToolDefinition],
    mode: SendMode,
    options: LlmRequestOptions,
    cancellation: &'a tokio_util::sync::CancellationToken,
    events: Option<tokio::sync::mpsc::Sender<ProviderStreamEvent>>,
    /// Tier carrying the tools; `None` when no tools are offered.
    tier: Option<ToolCallTier>,
    tool_settings: &'a ProviderToolSettings,
    degradation_session: &'a DegradationSession,
    /// Hold the (tool-free) reply to this schema.
    structured: Option<&'a StructuredOutput>,
}

struct FailoverControls<'a> {
    mode: SendMode,
    options: LlmRequestOptions,
    cancellation: &'a tokio_util::sync::CancellationToken,
    observed_attempts: Option<&'a std::sync::atomic::AtomicU32>,
    max_attempts_per_provider: Option<u32>,
    events: Option<tokio::sync::mpsc::Sender<ProviderStreamEvent>>,
    degradation_session: Option<&'a DegradationSession>,
    /// Hold the reply to this schema; only meaningful without tools.
    structured: Option<&'a StructuredOutput>,
}

struct ProviderAttemptOutcome {
    response: LlmResponse,
    model_id: String,
}

/// Concrete agent connector implementation.
pub struct AgentConnectorImpl {
    providers: DashMap<ProviderId, Arc<dyn LlmProviderAdapter>>,
    /// Optional backup provider for failover.
    backup_provider: DashMap<ProviderId, ProviderId>,
    /// Active sessions per agent.
    sessions: DashMap<AgentId, ProviderId>,
    /// Retry/backoff policy applied per provider on the send path.
    retry_policy: RetryPolicy,
    /// Clock used for backoff sleeps (injectable for deterministic tests).
    clock: Arc<dyn Clock>,
    /// Per-provider failure isolation.
    circuit_breakers: DashMap<ProviderId, Arc<crate::production::CircuitBreaker>>,
    /// Fail-closed residency and local/cloud routing rules, keyed by primary.
    routing_policies: DashMap<ProviderId, ProviderRoutingPolicy>,
    /// Tool-offering settings, keyed by primary.
    tool_settings: DashMap<ProviderId, ProviderToolSettings>,
    /// Operator capability values, keyed by provider. They replace whatever
    /// the adapter reports or discovers.
    capability_overrides: DashMap<ProviderId, CapabilityOverrides>,
    /// Where image attachments are resolved from before a request.
    attachment_store: std::sync::OnceLock<Arc<crate::vision::AttachmentStore>>,
    degradation_audit: RwLock<Option<Arc<dyn crate::observability::ObservabilityEngine>>>,
    /// `provider/model` pairs whose constrained-output endpoint closed the
    /// open `arguments` object of the JSON-schema envelope: they are sent the
    /// strict dialect (see [`crate::function_calling::EnvelopeDialect`]).
    strict_envelopes: DashMap<String, ()>,
}

impl Default for AgentConnectorImpl {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentConnectorImpl {
    pub fn new() -> Self {
        Self {
            providers: DashMap::new(),
            backup_provider: DashMap::new(),
            sessions: DashMap::new(),
            retry_policy: RetryPolicy::default(),
            clock: Arc::new(TokioClock),
            circuit_breakers: DashMap::new(),
            routing_policies: DashMap::new(),
            tool_settings: DashMap::new(),
            capability_overrides: DashMap::new(),
            attachment_store: std::sync::OnceLock::new(),
            degradation_audit: RwLock::new(None),
            strict_envelopes: DashMap::new(),
        }
    }

    /// Install the store image attachments are resolved from. Only the
    /// first installation takes effect.
    pub fn set_attachment_store(&self, store: Arc<crate::vision::AttachmentStore>) {
        let _ = self.attachment_store.set(store);
    }

    /// Override the retry/backoff policy (builder-style).
    pub fn with_retry_policy(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = policy;
        self
    }

    /// Probe each registered adapter at snapshot time. Unlike
    /// `list_providers`, this reports actual async health instead of assuming a
    /// registered provider is reachable.
    pub async fn probe_providers(&self) -> Vec<ProviderInfo> {
        let providers: Vec<_> = self
            .providers
            .iter()
            .map(|entry| Arc::clone(entry.value()))
            .collect();
        let mut health = Vec::with_capacity(providers.len());
        for provider in providers {
            health.push(ProviderInfo {
                id: provider.id().clone(),
                name: provider.name().to_string(),
                provider_type: provider.provider_type(),
                available: provider.is_available().await,
                circuit_open: self
                    .circuit_breakers
                    .get(provider.id())
                    .is_some_and(|breaker| !breaker.status().0),
                consecutive_failures: self
                    .circuit_breakers
                    .get(provider.id())
                    .map(|breaker| breaker.status().1)
                    .unwrap_or(0),
                capabilities: self.effective_capabilities(provider.as_ref()),
                routing_policy: self.routing_policy(provider.id()),
            });
        }
        health.sort_by(|a, b| a.id.cmp(&b.id));
        health
    }

    /// Inject a custom clock (used by tests to avoid real sleeps).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Set a backup provider for failover.
    pub fn set_backup(&self, primary: &ProviderId, backup: &ProviderId) {
        self.backup_provider.insert(primary.clone(), backup.clone());
    }

    pub fn set_routing_policy(&self, provider: &ProviderId, policy: ProviderRoutingPolicy) {
        self.routing_policies.insert(provider.clone(), policy);
    }

    /// Configure how tools are offered when `provider` is the primary: the
    /// tool-calling tier and the soft limit on offered definitions.
    pub fn set_tool_settings(&self, provider: &ProviderId, settings: ProviderToolSettings) {
        self.tool_settings.insert(provider.clone(), settings);
    }

    /// Tool-offering settings for `provider` (defaults when none were set).
    pub fn tool_settings(&self, provider: &ProviderId) -> ProviderToolSettings {
        self.tool_settings
            .get(provider)
            .map(|settings| settings.value().clone())
            .unwrap_or_default()
    }

    /// Set operator capability values for `provider`'s model. They win over
    /// the adapter's defaults and over anything it discovers, for every
    /// adapter, including ones that know nothing about overrides.
    pub fn set_capability_overrides(&self, provider: &ProviderId, overrides: CapabilityOverrides) {
        self.capability_overrides
            .insert(provider.clone(), overrides);
    }

    fn apply_capability_overrides(&self, provider: &ProviderId, info: &mut ModelInfo) {
        if let Some(overrides) = self.capability_overrides.get(provider) {
            overrides.apply(info);
        }
    }

    /// An adapter's capabilities with the operator's overrides applied.
    fn effective_capabilities(&self, adapter: &dyn LlmProviderAdapter) -> ProviderCapabilities {
        let mut info = ModelInfo::new(String::new(), adapter.capabilities(), ModelSource::Default);
        self.apply_capability_overrides(adapter.id(), &mut info);
        info.capabilities
    }

    /// Effective information for `model_id` on `provider`: discovery, then
    /// the adapter's configuration, then the operator's overrides. `None`
    /// for an unregistered provider. Discovery failure is not an error.
    pub async fn model_info(&self, provider: &ProviderId, model_id: &str) -> Option<ModelInfo> {
        let adapter = self
            .providers
            .get(provider)
            .map(|adapter| Arc::clone(adapter.value()))?;
        Some(self.resolve_model_info(&adapter, model_id).await)
    }

    async fn resolve_model_info(
        &self,
        adapter: &Arc<dyn LlmProviderAdapter>,
        model_id: &str,
    ) -> ModelInfo {
        // Discovery is best effort and bounded: an unreachable or slow model
        // listing must not delay or fail agent start-up.
        let mut info = tokio::time::timeout(MODEL_DISCOVERY_TIMEOUT, adapter.model_info(model_id))
            .await
            .unwrap_or_else(|_| {
                ModelInfo::new(model_id, adapter.capabilities(), ModelSource::Default)
            });
        self.apply_capability_overrides(adapter.id(), &mut info);
        info
    }

    /// Tier that would carry tools for `provider` as a primary.
    pub fn tool_tier(&self, provider: &ProviderId) -> Option<ToolCallTier> {
        let capabilities = self.effective_capabilities(self.providers.get(provider)?.as_ref());
        Some(ToolCallTier::select(
            self.tool_settings(provider).tool_mode,
            &capabilities,
        ))
    }

    /// Fit an agent's configured context budget (0 = unbounded) to its
    /// model's context window, leaving room for `output_reserve` completion
    /// tokens and converting with `provider`'s
    /// [`context_bytes_per_token`](ProviderToolSettings::context_bytes_per_token). A budget that had to be reduced is logged and audited as
    /// `context_budget_clamped`; an unknown window leaves the budget as is.
    pub fn fit_context_budget(
        &self,
        agent_id: AgentId,
        provider: &ProviderId,
        configured: u32,
        model: Option<&ModelInfo>,
        output_reserve: u32,
    ) -> u32 {
        let Some(model) = model else {
            return configured;
        };
        let bytes_per_token = self.tool_settings(provider).context_bytes_per_token.max(1);
        let Some(clamp) = clamp_context_budget(
            configured,
            model.context_window,
            output_reserve,
            bytes_per_token,
        ) else {
            return configured;
        };
        tracing::warn!(
            agent = %agent_id,
            model = %model.id,
            context_window = clamp.context_window,
            configured_budget = clamp.configured,
            budget = clamp.budget,
            prompt_tokens = clamp.prompt_tokens,
            bytes_per_token,
            source = ?model.source,
            "context budget exceeds the model's context window; clamping so older turns are paged out instead of truncated by the server"
        );
        let sink = self
            .degradation_audit
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(sink) = sink {
            sink.log_action(
                agent_id,
                crate::observability::AgentAction {
                    id: uuid::Uuid::new_v4(),
                    action_type: "context_budget_clamped".into(),
                    description: serde_json::json!({
                        "model_id": model.id,
                        "context_window": clamp.context_window,
                        "configured_budget": clamp.configured,
                        "budget": clamp.budget,
                        "prompt_tokens": clamp.prompt_tokens,
                        "bytes_per_token": bytes_per_token,
                        "source": model.source,
                    })
                    .to_string(),
                    resources_accessed: Vec::new(),
                    reasoning: None,
                    plan_context: None,
                    timestamp: chrono::Utc::now(),
                },
            );
        }
        clamp.budget
    }

    pub fn set_degradation_audit_sink(
        &self,
        sink: Arc<dyn crate::observability::ObservabilityEngine>,
    ) {
        *self
            .degradation_audit
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(sink);
    }

    pub fn validate_primary_tool_policy(
        &self,
        primary: &ProviderId,
        tools: &[ToolDefinition],
    ) -> Result<(), ConnectorError> {
        if !tools.is_empty()
            && self.routing_policy(primary).tool_incompatible_primary
                == ToolIncompatiblePrimaryPolicy::Reject
            && self
                .providers
                .get(primary)
                .is_some_and(|provider| !self.effective_capabilities(provider.as_ref()).tool_calls)
        {
            return Err(ConnectorError::ToolIncompatiblePrimary(
                crate::ProviderErrorContext {
                    provider: primary.clone(),
                    message: "operator policy rejects a primary without native tool support".into(),
                    request_id: None,
                },
            ));
        }
        Ok(())
    }

    fn report_tool_degradation(
        &self,
        session: &DegradationSession,
        record: ProviderToolDegradation,
    ) {
        *session
            .latest
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(record.clone());
        if session
            .reported
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        tracing::warn!(provider = %record.provider_id, model = %record.model_id,
            dropped_tool_count = record.dropped_tool_count, tier = ?record.tier,
            "primary provider is not using native tools; a fallback tool-calling tier applies");
        if let Some(agent_id) = session.agent_id {
            let sink = self
                .degradation_audit
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(sink) = sink {
                sink.log_action(
                    agent_id,
                    crate::observability::AgentAction {
                        id: uuid::Uuid::new_v4(),
                        action_type: "provider_tool_degradation".into(),
                        description: serde_json::to_string(&record)
                            .unwrap_or_else(|_| "provider tool degradation".into()),
                        resources_accessed: Vec::new(),
                        reasoning: None,
                        plan_context: None,
                        timestamp: chrono::Utc::now(),
                    },
                );
            }
        }
    }

    fn routing_policy(&self, provider: &ProviderId) -> ProviderRoutingPolicy {
        self.routing_policies
            .get(provider)
            .map(|policy| policy.value().clone())
            .unwrap_or_default()
    }

    fn provider_is_compatible(
        &self,
        primary_type: &ProviderType,
        candidate: &dyn LlmProviderAdapter,
        tools: &[ToolDefinition],
        policy: &ProviderRoutingPolicy,
        is_primary: bool,
    ) -> bool {
        let capabilities = self.effective_capabilities(candidate);
        // A primary's explicit reject/degraded policy is checked before the
        // entire chain. Backups must still implement native tool calls.
        if !is_primary && !tools.is_empty() && !capabilities.tool_calls {
            return false;
        }
        if !is_primary
            && *primary_type == ProviderType::Local
            && candidate.provider_type() == ProviderType::Cloud
            && !policy.allow_local_to_cloud
        {
            return false;
        }
        if let Some(required_region) = &policy.required_region {
            return capabilities
                .data_regions
                .iter()
                .any(|region| region.eq_ignore_ascii_case(required_region));
        }
        true
    }

    /// Resolve the ordered failover chain starting at `primary`: the primary
    /// itself followed by its backup, the backup's backup, and so on. Stops at
    /// the first cycle or unregistered link so the chain is always finite.
    fn failover_chain(&self, primary: &ProviderId) -> Vec<ProviderId> {
        let mut chain = vec![primary.clone()];
        let mut current = primary.clone();
        // Bounded by the number of registered providers to guard against cycles.
        let max_len = self.providers.len().saturating_add(1);
        while chain.len() < max_len {
            match self.backup_provider.get(&current) {
                Some(next) => {
                    let next_id = next.value().clone();
                    if chain.contains(&next_id) {
                        break;
                    }
                    chain.push(next_id.clone());
                    current = next_id;
                }
                None => break,
            }
        }
        chain
    }

    /// Send a request resiliently: retry-with-backoff against the primary, then
    /// fail over down the backup chain. Transient errors are retried; permanent
    /// (protocol/auth) errors short-circuit retry for that provider but still
    /// permit failover to the next provider.
    ///
    /// `mode` selects the streaming vs non-streaming session method; both honor
    /// the same retry/failover semantics.
    pub async fn send_with_failover(
        &self,
        primary: &ProviderId,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        mode: SendMode,
    ) -> Result<SendOutcome, ConnectorError> {
        let cancellation = tokio_util::sync::CancellationToken::new();
        self.send_with_failover_controlled(
            primary,
            messages,
            tools,
            mode,
            LlmRequestOptions::default(),
            &cancellation,
        )
        .await
    }

    /// Cancellation- and output-bound-aware resilient send used by production
    /// executors. Every retry and failover attempt receives the same controls.
    pub async fn send_with_failover_controlled(
        &self,
        primary: &ProviderId,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        mode: SendMode,
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<SendOutcome, ConnectorError> {
        self.send_with_failover_observed(
            primary,
            messages,
            tools,
            FailoverControls {
                mode,
                options,
                cancellation,
                observed_attempts: None,
                max_attempts_per_provider: None,
                events: None,
                degradation_session: None,
                structured: None,
            },
        )
        .await
    }

    async fn send_with_failover_observed(
        &self,
        primary: &ProviderId,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        controls: FailoverControls<'_>,
    ) -> Result<SendOutcome, ConnectorError> {
        if let Some(attempts) = controls.observed_attempts {
            attempts.store(0, std::sync::atomic::Ordering::Release);
        }
        let chain = self.failover_chain(primary);
        let mut total_attempts: u32 = 0;
        let mut last_err: Option<ConnectorError> = None;
        let routing_policy = self.routing_policy(primary);
        let ephemeral_session = DegradationSession::new(None);
        let degradation_session = controls.degradation_session.unwrap_or(&ephemeral_session);
        *degradation_session
            .latest
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        degradation_session.set_tier(None);
        let tool_settings = self.tool_settings(primary);
        if controls.cancellation.is_cancelled() {
            return Err(ConnectorError::cancelled(primary.clone(), None));
        }
        self.validate_primary_tool_policy(primary, tools)?;
        let primary_type = self
            .providers
            .get(primary)
            .map(|provider| provider.provider_type())
            .unwrap_or(ProviderType::Cloud);

        for (provider_index, provider_id) in chain.into_iter().enumerate() {
            let adapter = match self.providers.get(&provider_id) {
                Some(a) => a.value().clone(),
                None => {
                    last_err = Some(ConnectorError::ProviderUnavailable(provider_id.clone()));
                    continue;
                }
            };
            if !self.provider_is_compatible(
                &primary_type,
                adapter.as_ref(),
                tools,
                &routing_policy,
                provider_index == 0,
            ) {
                last_err = Some(ConnectorError::ProviderUnavailable(format!(
                    "{provider_id} is incompatible with the request routing policy"
                )));
                continue;
            }
            let breaker = self
                .circuit_breakers
                .get(&provider_id)
                .map(|breaker| Arc::clone(breaker.value()));
            if breaker
                .as_ref()
                .is_some_and(|breaker| !breaker.is_available())
            {
                last_err = Some(ConnectorError::ProviderUnavailable(format!(
                    "{provider_id} circuit is open"
                )));
                continue;
            }

            match self
                .send_one_provider(
                    &adapter,
                    ProviderSend {
                        messages: &messages,
                        tools,
                        mode: controls.mode,
                        options: controls.options,
                        cancellation: controls.cancellation,
                        events: controls.events.clone(),
                        // Backups are only reached when they implement
                        // native tool calls (`provider_is_compatible`).
                        tier: (!tools.is_empty()).then(|| {
                            if provider_index == 0 {
                                ToolCallTier::select(
                                    tool_settings.tool_mode,
                                    &self.effective_capabilities(adapter.as_ref()),
                                )
                            } else {
                                ToolCallTier::Native
                            }
                        }),
                        tool_settings: &tool_settings,
                        degradation_session,
                        structured: controls.structured.filter(|_| tools.is_empty()),
                    },
                    &mut total_attempts,
                    controls.observed_attempts,
                    controls.max_attempts_per_provider,
                )
                .await
            {
                Ok(outcome) => {
                    if let Some(breaker) = &breaker {
                        breaker.record_success();
                    }
                    return Ok(SendOutcome {
                        response: outcome.response,
                        served_by: provider_id,
                        model_id: outcome.model_id,
                        attempts: total_attempts,
                        tool_degradation: degradation_session.latest(),
                    });
                }
                Err(error) => {
                    if matches!(
                        error,
                        ConnectorError::Cancelled(_)
                            | ConnectorError::ContentFiltered(_)
                            | ConnectorError::PartialStream(_)
                    ) {
                        return Err(error);
                    }
                    // A provider that answered with when to return is up:
                    // opening its circuit would replace that answer with
                    // "circuit is open" for every later caller.
                    if is_transient(&error) && !self.wait_is_the_callers(&error) {
                        if let Some(breaker) = &breaker {
                            breaker.record_failure();
                        }
                    }
                    last_err = Some(error);
                }
            }
        }

        Err(last_err
            .unwrap_or_else(|| ConnectorError::ProviderUnavailable(primary.clone()))
            .clone())
    }

    /// Whether `error` is a throttle whose stated retry-after is longer than
    /// any backoff this connector sleeps. Such an error goes back to the
    /// caller with its retry-after, which decides whether to wait that long.
    fn wait_is_the_callers(&self, error: &ConnectorError) -> bool {
        matches!(
            error,
            ConnectorError::RateLimited(limit) if limit
                .retry_after_ms
                .is_some_and(|ms| Duration::from_millis(ms) > self.retry_policy.max_backoff)
        )
    }

    /// Drive retry-with-backoff against a single provider. Returns the first
    /// success, or the last error once attempts are exhausted / a permanent
    /// error is hit.
    async fn send_one_provider(
        &self,
        adapter: &Arc<dyn LlmProviderAdapter>,
        request: ProviderSend<'_>,
        total_attempts: &mut u32,
        observed_attempts: Option<&std::sync::atomic::AtomicU32>,
        max_attempts_per_provider: Option<u32>,
    ) -> Result<ProviderAttemptOutcome, ConnectorError> {
        let max_attempts = max_attempts_per_provider
            .unwrap_or(self.retry_policy.max_attempts)
            .max(1);
        let mut last_err: Option<ConnectorError> = None;

        for attempt in 0..max_attempts {
            if attempt > 0 {
                tokio::select! {
                    biased;
                    _ = request.cancellation.cancelled() => {
                        return Err(ConnectorError::cancelled(adapter.id().clone(), None));
                    }
                    _ = self.clock.sleep(self.retry_policy.backoff_for(attempt - 1)) => {}
                }
            }
            let attempts_before_session = *total_attempts;
            *total_attempts = total_attempts.saturating_add(1);
            if let Some(observed) = observed_attempts {
                observed.store(*total_attempts, std::sync::atomic::Ordering::Release);
            }

            // A fresh session per attempt so a torn-down connection is rebuilt.
            let session = match adapter.create_session().await {
                Ok(s) => s,
                Err(e) => {
                    let transient = is_transient(&e);
                    last_err = Some(e);
                    if !transient {
                        break;
                    }
                    continue;
                }
            };
            if request.options.max_output_tokens.is_some() && !session.enforces_max_output_tokens()
            {
                return Err(ConnectorError::invalid_request(
                    adapter.id().clone(),
                    "adapter does not enforce max_output_tokens",
                    None,
                ));
            }
            let model_id = session.model_id().to_string();
            validate_provider_history(request.messages, adapter.id(), &model_id)?;
            // Effort and cache breakpoints follow what the serving model
            // reports, so a failover target that lacks them never sees them.
            let options = request.options.resolved_for(&match session.model_info() {
                Some(mut info) => {
                    self.apply_capability_overrides(adapter.id(), &mut info);
                    info.capabilities
                }
                None => self.effective_capabilities(adapter.as_ref()),
            });

            let (offered, hidden) = crate::function_calling::limit_offered_tools(
                request.tools,
                request.tool_settings.max_offered_tools,
                &request.tool_settings.core_tools,
            );
            let more_tools_note = crate::function_calling::render_more_tools_note(&hidden);
            let envelope_key = format!("{}/{model_id}", adapter.id());
            let mut dialect = if self.strict_envelopes.contains_key(&envelope_key) {
                crate::function_calling::EnvelopeDialect::Strict
            } else {
                crate::function_calling::EnvelopeDialect::Open
            };
            if let Some(tier @ (ToolCallTier::JsonSchema | ToolCallTier::Prompt)) = request.tier {
                self.report_tool_degradation(
                    request.degradation_session,
                    ProviderToolDegradation {
                        provider_id: adapter.id().clone(),
                        model_id: model_id.clone(),
                        dropped_tool_count: u32::try_from(request.tools.len()).unwrap_or(u32::MAX),
                        tier,
                    },
                );
            }
            let mut system_note = match request.tier {
                Some(ToolCallTier::Prompt) => {
                    crate::function_calling::render_tools_prompt(&offered)
                }
                Some(ToolCallTier::JsonSchema) => {
                    crate::function_calling::render_structured_prompt(&offered, dialect)
                }
                Some(ToolCallTier::Native) | None => String::new(),
            };
            if !more_tools_note.is_empty() {
                if !system_note.is_empty() {
                    system_note.push('\n');
                }
                system_note.push_str(&more_tools_note);
            }
            let mut messages = match request.tier {
                // The constrained tier talks to a model without tool roles in
                // its template, so earlier calls and results become text.
                Some(ToolCallTier::JsonSchema) => flatten_tool_history(request.messages),
                _ => request.messages.to_vec(),
            };
            if !system_note.is_empty() {
                messages.insert(0, StandardMessage::system(system_note));
            }
            if messages
                .iter()
                .any(|message| !message.attachments.is_empty())
            {
                // Images go only to a model that reports vision through an
                // adapter that can carry them; otherwise each becomes a note.
                let vision = adapter.sends_image_attachments()
                    && match session.model_info() {
                        Some(mut info) => {
                            self.apply_capability_overrides(adapter.id(), &mut info);
                            info.capabilities.vision
                        }
                        None => self.effective_capabilities(adapter.as_ref()).vision,
                    };
                crate::vision::prepare_attachments(
                    &mut messages,
                    vision,
                    self.attachment_store.get().map(Arc::as_ref),
                );
            }
            let tools: &[ToolDefinition] = match request.tier {
                Some(ToolCallTier::Native) => &offered,
                _ => &[],
            };

            let result = if let Some(output) = request.structured {
                // A caller-supplied schema for a tool-free reply. The reply
                // is the JSON itself, so it is returned as the content and
                // not streamed.
                session
                    .send_structured(messages, output, options, request.cancellation)
                    .await
            } else if request.tier == Some(ToolCallTier::JsonSchema) {
                let mut messages = messages;
                let result = loop {
                    let output = StructuredOutput::new(
                        crate::function_calling::STRUCTURED_REPLY_SCHEMA_NAME,
                        crate::function_calling::structured_reply_schema(
                            &offered, &hidden, dialect,
                        ),
                    );
                    let result = session
                        .send_structured(
                            messages.clone(),
                            &output,
                            options,
                            request.cancellation,
                        )
                        .await;
                    let closed = result.as_ref().is_ok_and(|response| {
                        arguments_were_closed(&response.content, request.tools)
                    });
                    if dialect == crate::function_calling::EnvelopeDialect::Open && closed {
                        // The endpoint closed the open arguments object, so
                        // the model could only send `{}`. Ask again with the
                        // arguments as a string, and keep doing so.
                        tracing::warn!(
                            provider = %adapter.id(), model = %model_id,
                            "the constrained-output endpoint closed the open arguments object; using the strict envelope"
                        );
                        self.strict_envelopes.insert(envelope_key.clone(), ());
                        dialect = crate::function_calling::EnvelopeDialect::Strict;
                        if let Some(first) = messages.first_mut() {
                            let mut note =
                                crate::function_calling::render_structured_prompt(&offered, dialect);
                            if !more_tools_note.is_empty() {
                                note.push('\n');
                                note.push_str(&more_tools_note);
                            }
                            first.content = note;
                        }
                        continue;
                    }
                    break result.map(|response| structured_reply_response(response, request.tools));
                };
                if let (Ok(response), SendMode::Streaming, Some(events)) =
                    (&result, request.mode, request.events.as_ref())
                {
                    // Constrained replies are not streamed: the JSON envelope
                    // is not user-visible text. Publish the decoded answer.
                    if !response.content.is_empty() {
                        ProviderEventSink::new(events.clone())
                            .emit(ProviderStreamEvent::TextDelta(response.content.clone()))
                            .await;
                    }
                }
                result
            } else {
                match request.mode {
                    SendMode::NonStreaming => {
                        session
                            .send_controlled(messages, tools, options, request.cancellation)
                            .await
                    }
                    SendMode::Streaming => {
                        if let Some(events) = request.events.as_ref() {
                            let sink =
                                ProviderEventSink::new(events.clone()).with_thinking_filter();
                            let result = session
                                .send_streaming_events_controlled(
                                    messages,
                                    tools,
                                    options,
                                    request.cancellation,
                                    sink.clone(),
                                )
                                .await;
                            if result.is_ok() {
                                sink.finish().await;
                            }
                            if result.is_err()
                                && sink.has_emitted()
                                && !matches!(
                                    result,
                                    Err(ConnectorError::Cancelled(_)
                                        | ConnectorError::ContentFiltered(_))
                                )
                            {
                                Err(ConnectorError::PartialStream(
                                    "provider failed after publishing output; retry and failover were suppressed"
                                        .into(),
                                ))
                            } else {
                                result
                            }
                        } else {
                            session
                                .send_streaming_controlled(
                                    messages,
                                    tools,
                                    options,
                                    request.cancellation,
                                )
                                .await
                        }
                    }
                }
            }
            .map(strip_response_thinking);

            *total_attempts =
                attempts_before_session.saturating_add(session.last_attempts().unwrap_or(1));
            if let Some(observed) = observed_attempts {
                observed.store(*total_attempts, std::sync::atomic::Ordering::Release);
            }
            match result {
                Ok(response) => {
                    request.degradation_session.set_tier(request.tier);
                    return Ok(ProviderAttemptOutcome { response, model_id });
                }
                Err(e) => {
                    if matches!(
                        e,
                        ConnectorError::Cancelled(_) | ConnectorError::ContentFiltered(_)
                    ) {
                        return Err(e);
                    }
                    // A provider that says to come back later than this loop
                    // will ever sleep is not retried here: the caller owns
                    // that wait, and hammering only spends its patience.
                    let transient = is_transient(&e) && !self.wait_is_the_callers(&e);
                    last_err = Some(e);
                    // Permanent errors won't improve with retry on this provider.
                    if !transient {
                        break;
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ConnectorError::ConnectionFailed("no attempts produced a result".into())
        }))
    }

    /// Create a session that keeps retry and failover load-bearing after the
    /// executor has been constructed.
    pub async fn connect_resilient(
        self: &Arc<Self>,
        agent_id: AgentId,
        provider_id: &ProviderId,
    ) -> Result<Box<dyn LlmSession>, ConnectorError> {
        let provider = self
            .providers
            .get(provider_id)
            .map(|provider| Arc::clone(provider.value()))
            .ok_or_else(|| ConnectorError::ProviderUnavailable(provider_id.clone()))?;
        let configured_model = provider.create_session().await?.model_id().to_string();
        let model_info = self.resolve_model_info(&provider, &configured_model).await;
        self.sessions.insert(agent_id, provider_id.clone());
        Ok(Box::new(ResilientSession {
            connector: Arc::clone(self),
            primary: provider_id.clone(),
            model_info,
            configured_model: configured_model.clone(),
            last_attribution: RwLock::new((provider_id.clone(), configured_model)),
            last_attempts: std::sync::atomic::AtomicU32::new(0),
            degradation: DegradationSession::new(Some(agent_id)),
            schema_bounds_refused: std::sync::atomic::AtomicBool::new(false),
        }))
    }
}

/// Upper bound on the model-discovery request made when a session is opened.
const MODEL_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Remove inline reasoning from a provider reply. Signed native replies keep
/// their text untouched: it is replayed to the provider verbatim.
fn strip_response_thinking(mut response: LlmResponse) -> LlmResponse {
    if response.provider_metadata.is_none() && response.content.contains("think>") {
        response.content = crate::function_calling::strip_thinking(&response.content);
    }
    response
}

/// Whether a constrained-output reply calls a tool that needs arguments with
/// empty or null `arguments`: the symptom of an endpoint that silently
/// closes open objects in a reply schema.
fn arguments_were_closed(content: &str, tools: &[ToolDefinition]) -> bool {
    let visible = crate::function_calling::strip_thinking(content);
    let Ok(value) = serde_json::from_str::<serde_json::Value>(visible.trim()) else {
        return false;
    };
    let empty = match value.get("arguments") {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Object(arguments)) => arguments.is_empty(),
        Some(_) => false,
    };
    let needs_arguments = value
        .get("tool")
        .and_then(|name| name.as_str())
        .and_then(|name| tools.iter().find(|tool| tool.name == name))
        .and_then(|tool| tool.parameters.get("required"))
        .and_then(|required| required.as_array())
        .is_some_and(|required| !required.is_empty());
    value.get("action").and_then(|action| action.as_str()) == Some("tool")
        && empty
        && needs_arguments
}

/// Turn a constrained-output reply into an ordinary response: a final answer
/// becomes the content, a tool request becomes one tool call, with its
/// arguments checked against that tool's schema in `tools`.
fn structured_reply_response(mut response: LlmResponse, tools: &[ToolDefinition]) -> LlmResponse {
    if !response.tool_calls.is_empty() {
        return response;
    }
    let visible = crate::function_calling::strip_thinking(&response.content);
    let call_id = format!("schema_call_{}", uuid::Uuid::new_v4().simple());
    match crate::function_calling::parse_structured_reply_checked(&visible, &call_id, tools) {
        crate::function_calling::StructuredReply::Final(answer) => {
            response.content = answer;
        }
        crate::function_calling::StructuredReply::ToolCall(call) => {
            response.content = String::new();
            response.tool_calls = vec![call];
            response.finish_reason = Some("tool_calls".into());
        }
        crate::function_calling::StructuredReply::Unstructured => {}
    }
    response
}

/// Rewrite tool-call turns and tool results as plain text for a model whose
/// chat template has no tool roles. Consecutive results share one user turn so
/// roles keep alternating.
fn flatten_tool_history(messages: &[StandardMessage]) -> Vec<StandardMessage> {
    let mut flattened: Vec<StandardMessage> = Vec::with_capacity(messages.len());
    let mut last_was_result = false;
    for message in messages {
        if message.role == "tool" {
            let label = message.tool_call_id.as_deref().unwrap_or("tool");
            let text = format!("Tool result ({label}):\n{}", message.content);
            match flattened.last_mut() {
                Some(previous) if last_was_result => {
                    previous.content.push_str("\n\n");
                    previous.content.push_str(&text);
                }
                _ => flattened.push(StandardMessage::user(text)),
            }
            last_was_result = true;
            continue;
        }
        last_was_result = false;
        match message.tool_calls.as_deref() {
            Some(calls) if !calls.is_empty() => {
                let mut content = message.content.clone();
                for call in calls {
                    if !content.is_empty() {
                        content.push('\n');
                    }
                    content.push_str(
                        &serde_json::json!({"tool": call.name, "arguments": call.arguments})
                            .to_string(),
                    );
                }
                flattened.push(StandardMessage::assistant(content));
            }
            _ => flattened.push(StandardMessage {
                provider_metadata: None,
                tool_calls: None,
                ..message.clone()
            }),
        }
    }
    flattened
}

struct ResilientSession {
    connector: Arc<AgentConnectorImpl>,
    primary: ProviderId,
    model_info: ModelInfo,
    configured_model: String,
    last_attribution: RwLock<(ProviderId, String)>,
    last_attempts: std::sync::atomic::AtomicU32,
    degradation: DegradationSession,
    /// Set once the provider has refused a schema that carried count or
    /// length bounds and accepted it without them: later schemas are sent
    /// without bounds from the start.
    schema_bounds_refused: std::sync::atomic::AtomicBool,
}

impl ResilientSession {
    async fn send_structured_once(
        &self,
        messages: Vec<StandardMessage>,
        output: &StructuredOutput,
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        let outcome = self
            .connector
            .send_with_failover_observed(
                &self.primary,
                messages,
                &[],
                FailoverControls {
                    mode: SendMode::NonStreaming,
                    options,
                    cancellation,
                    observed_attempts: Some(&self.last_attempts),
                    max_attempts_per_provider: Some(1),
                    events: None,
                    degradation_session: Some(&self.degradation),
                    structured: Some(output),
                },
            )
            .await?;
        self.last_attempts
            .store(outcome.attempts, std::sync::atomic::Ordering::Release);
        *self
            .last_attribution
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            (outcome.served_by, outcome.model_id);
        Ok(outcome.response)
    }
}

#[async_trait::async_trait]
impl LlmSession for ResilientSession {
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
        let cancellation = tokio_util::sync::CancellationToken::new();
        self.send_controlled(messages, tools, options, &cancellation)
            .await
    }

    async fn send_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        let outcome = self
            .connector
            .send_with_failover_observed(
                &self.primary,
                messages,
                tools,
                FailoverControls {
                    mode: SendMode::NonStreaming,
                    options,
                    cancellation,
                    observed_attempts: Some(&self.last_attempts),
                    max_attempts_per_provider: Some(1),
                    events: None,
                    degradation_session: Some(&self.degradation),
                    structured: None,
                },
            )
            .await?;
        self.last_attempts
            .store(outcome.attempts, std::sync::atomic::Ordering::Release);
        *self
            .last_attribution
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            (outcome.served_by, outcome.model_id);
        Ok(outcome.response)
    }

    async fn send_streaming_events_controlled(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
        events: ProviderEventSink,
    ) -> Result<LlmResponse, ConnectorError> {
        let outcome = self
            .connector
            .send_with_failover_observed(
                &self.primary,
                messages,
                tools,
                FailoverControls {
                    mode: SendMode::Streaming,
                    options,
                    cancellation,
                    observed_attempts: Some(&self.last_attempts),
                    max_attempts_per_provider: Some(1),
                    events: Some(events.sender.clone()),
                    degradation_session: Some(&self.degradation),
                    structured: None,
                },
            )
            .await?;
        self.last_attempts
            .store(outcome.attempts, std::sync::atomic::Ordering::Release);
        *self
            .last_attribution
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            (outcome.served_by, outcome.model_id);
        Ok(outcome.response)
    }

    async fn send_structured(
        &self,
        messages: Vec<StandardMessage>,
        output: &StructuredOutput,
        options: LlmRequestOptions,
        cancellation: &tokio_util::sync::CancellationToken,
    ) -> Result<LlmResponse, ConnectorError> {
        if !self.model_info.capabilities.json_schema_output {
            return Err(ConnectorError::invalid_request(
                self.primary.clone(),
                "the model does not report JSON-schema constrained output",
                None,
            ));
        }
        // Schema dialects differ per provider. The full schema is tried
        // first; a provider that refuses it as an invalid request is asked
        // once more without count and length bounds, and the session then
        // remembers that. The bounds are never dropped without a record: the
        // downgrade is logged, and callers validate replies themselves.
        use std::sync::atomic::Ordering;
        let (lowered, removed) = output.without_bounds();
        if removed == 0 {
            return self
                .send_structured_once(messages, output, options, cancellation)
                .await;
        }
        if self.schema_bounds_refused.load(Ordering::Acquire) {
            return self
                .send_structured_once(messages, &lowered, options, cancellation)
                .await;
        }
        match self
            .send_structured_once(messages.clone(), output, options, cancellation)
            .await
        {
            Err(ConnectorError::InvalidRequest(context)) => {
                tracing::warn!(
                    provider = %self.primary, schema = %output.name, removed,
                    reason = %context.message,
                    "the provider refused the reply schema; retrying once without count and length bounds"
                );
                let response = self
                    .send_structured_once(messages, &lowered, options, cancellation)
                    .await?;
                self.schema_bounds_refused.store(true, Ordering::Release);
                Ok(response)
            }
            other => other,
        }
    }

    async fn send_streaming(
        &self,
        messages: Vec<StandardMessage>,
        tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        let cancellation = tokio_util::sync::CancellationToken::new();
        self.send_streaming_controlled(messages, tools, LlmRequestOptions::default(), &cancellation)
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
        let outcome = self
            .connector
            .send_with_failover_observed(
                &self.primary,
                messages,
                tools,
                FailoverControls {
                    mode: SendMode::Streaming,
                    options,
                    cancellation,
                    observed_attempts: Some(&self.last_attempts),
                    max_attempts_per_provider: Some(1),
                    events: None,
                    degradation_session: Some(&self.degradation),
                    structured: None,
                },
            )
            .await?;
        self.last_attempts
            .store(outcome.attempts, std::sync::atomic::Ordering::Release);
        *self
            .last_attribution
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            (outcome.served_by, outcome.model_id);
        Ok(outcome.response)
    }

    fn enforces_max_output_tokens(&self) -> bool {
        true
    }

    fn provider_id(&self) -> &ProviderId {
        &self.primary
    }

    fn model_id(&self) -> &str {
        &self.configured_model
    }

    fn last_tool_degradation(&self) -> Option<ProviderToolDegradation> {
        self.degradation.latest()
    }

    fn last_tool_tier(&self) -> Option<ToolCallTier> {
        self.degradation.tier()
    }

    fn model_info(&self) -> Option<ModelInfo> {
        Some(self.model_info.clone())
    }

    fn offered_tool_definitions(&self, tools: &[ToolDefinition]) -> Option<Vec<ToolDefinition>> {
        let settings = self.connector.tool_settings(&self.primary);
        let (offered, hidden) = crate::function_calling::limit_offered_tools(
            tools,
            settings.max_offered_tools,
            &settings.core_tools,
        );
        (!hidden.is_empty()).then_some(offered)
    }

    fn tool_prompt_overhead(&self, tools: &[ToolDefinition]) -> u32 {
        if tools.is_empty() {
            return 0;
        }
        let settings = self.connector.tool_settings(&self.primary);
        let (offered, hidden) = crate::function_calling::limit_offered_tools(
            tools,
            settings.max_offered_tools,
            &settings.core_tools,
        );
        let tier = self.connector.tool_tier(&self.primary);
        let mut prompt = match tier {
            Some(ToolCallTier::Prompt) => crate::function_calling::render_tools_prompt(&offered),
            // The schema repeats every parameter schema once more.
            Some(ToolCallTier::JsonSchema) => {
                // The strict dialect's prompt is the longer one.
                let dialect = crate::function_calling::EnvelopeDialect::Strict;
                let mut prompt =
                    crate::function_calling::render_structured_prompt(&offered, dialect);
                prompt.push_str(
                    &crate::function_calling::structured_reply_schema(&offered, &hidden, dialect)
                        .to_string(),
                );
                prompt
            }
            Some(ToolCallTier::Native) | None => String::new(),
        };
        prompt.push_str(&crate::function_calling::render_more_tools_note(&hidden));
        if prompt.is_empty() {
            return 0;
        }
        let message = StandardMessage::system(prompt);
        let shim_tokens = serde_json::to_vec(&message).map_or(u32::MAX, |bytes| {
            u32::try_from(bytes.len())
                .unwrap_or(u32::MAX)
                .saturating_add(4)
        });
        if tier == Some(ToolCallTier::Native) {
            // The note travels in addition to the native definitions.
            return shim_tokens;
        }
        let native_tokens = serde_json::to_vec(&offered).map_or(u32::MAX, |bytes| {
            u32::try_from(bytes.len()).unwrap_or(u32::MAX)
        });
        // Native definitions and their plaintext replacement are alternative
        // wire representations. Reserve their maximum for failover, not both.
        shim_tokens.saturating_sub(native_tokens)
    }

    fn validate_tool_policy(&self, tools: &[ToolDefinition]) -> Result<(), ConnectorError> {
        self.connector
            .validate_primary_tool_policy(&self.primary, tools)
    }

    fn last_attribution(&self) -> Option<(ProviderId, String)> {
        Some(
            self.last_attribution
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
        )
    }

    fn last_attempts(&self) -> Option<u32> {
        Some(
            self.last_attempts
                .load(std::sync::atomic::Ordering::Acquire),
        )
    }

    fn handles_retries(&self) -> bool {
        false
    }

    fn max_provider_attempts(&self) -> u32 {
        self.connector
            .failover_chain(&self.primary)
            .iter()
            .fold(0_u32, |total, id| {
                let attempts = self
                    .connector
                    .providers
                    .get(id)
                    .map(|adapter| adapter.max_provider_attempts().max(1))
                    .unwrap_or(1);
                total.saturating_add(attempts)
            })
            .max(1)
    }
}

#[async_trait::async_trait]
impl AgentConnector for AgentConnectorImpl {
    fn register_provider(
        &self,
        adapter: Arc<dyn LlmProviderAdapter>,
    ) -> Result<(), ConnectorError> {
        let id = adapter.id().clone();
        self.providers.insert(id.clone(), adapter);
        self.circuit_breakers
            .insert(id, Arc::new(crate::production::CircuitBreaker::new(3, 30)));
        Ok(())
    }

    async fn connect(
        &self,
        agent_id: AgentId,
        provider_id: &ProviderId,
    ) -> Result<Box<dyn LlmSession>, ConnectorError> {
        let provider = self
            .providers
            .get(provider_id)
            .ok_or_else(|| ConnectorError::ProviderUnavailable(provider_id.clone()))?;

        // Check availability
        if !provider.is_available().await {
            // Try failover
            if let Some(backup_id) = self.backup_provider.get(provider_id) {
                if let Some(backup) = self.providers.get(backup_id.value()) {
                    if backup.is_available().await {
                        let session = backup.create_session().await?;
                        self.sessions.insert(agent_id, backup_id.value().clone());
                        return Ok(session);
                    }
                }
            }
            return Err(ConnectorError::ProviderUnavailable(
                match provider.unavailability_hint().await {
                    Some(hint) => format!("{provider_id} is unavailable: {hint}"),
                    None => format!("{provider_id} is unavailable and no backup available"),
                },
            ));
        }

        let session = provider.create_session().await?;
        self.sessions.insert(agent_id, provider_id.clone());
        Ok(session)
    }

    fn list_providers(&self) -> Vec<ProviderInfo> {
        self.providers
            .iter()
            .map(|entry| {
                let adapter = entry.value();
                ProviderInfo {
                    id: adapter.id().clone(),
                    name: adapter.name().to_string(),
                    provider_type: adapter.provider_type(),
                    available: self
                        .circuit_breakers
                        .get(adapter.id())
                        .is_none_or(|breaker| breaker.status().0),
                    circuit_open: self
                        .circuit_breakers
                        .get(adapter.id())
                        .is_some_and(|breaker| !breaker.status().0),
                    consecutive_failures: self
                        .circuit_breakers
                        .get(adapter.id())
                        .map(|breaker| breaker.status().1)
                        .unwrap_or(0),
                    capabilities: self.effective_capabilities(adapter.as_ref()),
                    routing_policy: self.routing_policy(adapter.id()),
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_arguments_are_recognised_only_for_a_tool_that_needs_some() {
        let tools = [
            ToolDefinition {
                name: "read_file".into(),
                description: String::new(),
                parameters: serde_json::json!({"type": "object", "required": ["path"]}),
            },
            ToolDefinition {
                name: "git_status".into(),
                description: String::new(),
                parameters: serde_json::json!({"type": "object"}),
            },
        ];
        let reply = |tool: &str, arguments: &str| {
            format!(r#"{{"action":"tool","tool":"{tool}","arguments":{arguments},"final":null}}"#)
        };
        assert!(arguments_were_closed(&reply("read_file", "{}"), &tools));
        assert!(arguments_were_closed(&reply("read_file", "null"), &tools));
        assert!(!arguments_were_closed(
            &reply("read_file", r#"{"path":"a"}"#),
            &tools
        ));
        assert!(!arguments_were_closed(
            &reply("read_file", r#""{}""#),
            &tools
        ));
        assert!(!arguments_were_closed(&reply("git_status", "{}"), &tools));
        assert!(!arguments_were_closed(&reply("unknown", "{}"), &tools));
        assert!(!arguments_were_closed(
            r#"{"action":"final","tool":null,"arguments":null,"final":"x"}"#,
            &tools
        ));
        assert!(!arguments_were_closed("not json", &tools));
    }

    struct MockAdapter {
        id: ProviderId,
        available: bool,
    }

    struct MockSession {
        provider_id: ProviderId,
    }

    #[async_trait::async_trait]
    impl LlmSession for MockSession {
        async fn send(
            &self,
            _messages: Vec<StandardMessage>,
        ) -> Result<LlmResponse, ConnectorError> {
            Ok(LlmResponse {
                provider_metadata: None,
                content: "response".into(),
                finish_reason: Some("stop".into()),
                tokens_used: 10,
                usage: Default::default(),
                tool_calls: vec![],
            })
        }
        async fn send_with_tools(
            &self,
            messages: Vec<StandardMessage>,
            _tools: &[ToolDefinition],
        ) -> Result<LlmResponse, ConnectorError> {
            self.send(messages).await
        }
        fn provider_id(&self) -> &ProviderId {
            &self.provider_id
        }
    }

    #[async_trait::async_trait]
    impl LlmProviderAdapter for MockAdapter {
        fn id(&self) -> &ProviderId {
            &self.id
        }
        fn name(&self) -> &str {
            "Mock"
        }
        fn provider_type(&self) -> ProviderType {
            ProviderType::Cloud
        }
        async fn is_available(&self) -> bool {
            self.available
        }
        async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
            Ok(Box::new(MockSession {
                provider_id: self.id.clone(),
            }))
        }
        fn translate_to_provider(&self, msg: &StandardMessage) -> serde_json::Value {
            serde_json::json!({"role": msg.role, "content": msg.content})
        }
        fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
            Some(StandardMessage::user(
                value.get("content")?.as_str()?.to_string(),
            ))
        }
    }

    /// No-op clock so backoff tests run instantly and deterministically.
    struct NoopClock;
    #[async_trait::async_trait]
    impl Clock for NoopClock {
        async fn sleep(&self, _dur: Duration) {}
    }

    /// Adapter whose session fails a configurable number of times before
    /// succeeding, with a configurable error kind. Counts attempts so tests can
    /// assert retry/no-retry behavior precisely.
    struct ScriptedAdapter {
        id: ProviderId,
        available: bool,
        /// Number of leading attempts that fail (per fresh session, the failure
        /// is decided by the shared counter).
        fail_count: u32,
        /// Whether the failure is transient (retryable) or permanent.
        transient: bool,
        attempts: Arc<std::sync::atomic::AtomicU32>,
    }

    struct ScriptedSession {
        provider_id: ProviderId,
        fail_count: u32,
        transient: bool,
        attempts: Arc<std::sync::atomic::AtomicU32>,
    }

    #[async_trait::async_trait]
    impl LlmSession for ScriptedSession {
        async fn send(
            &self,
            _messages: Vec<StandardMessage>,
        ) -> Result<LlmResponse, ConnectorError> {
            let n = self
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n < self.fail_count {
                if self.transient {
                    Err(ConnectorError::ConnectionFailed(format!("transient #{n}")))
                } else {
                    Err(ConnectorError::ProtocolError(format!("permanent #{n}")))
                }
            } else {
                Ok(LlmResponse {
                    provider_metadata: None,
                    content: format!("ok from {}", self.provider_id),
                    finish_reason: Some("stop".into()),
                    tokens_used: 7,
                    usage: Default::default(),
                    tool_calls: vec![],
                })
            }
        }
        async fn send_with_tools(
            &self,
            messages: Vec<StandardMessage>,
            _tools: &[ToolDefinition],
        ) -> Result<LlmResponse, ConnectorError> {
            self.send(messages).await
        }
        fn provider_id(&self) -> &ProviderId {
            &self.provider_id
        }
    }

    struct PartialStreamAdapter {
        id: ProviderId,
        fail_after_delta: bool,
        attempts: Arc<std::sync::atomic::AtomicU32>,
    }

    struct PartialStreamSession {
        provider_id: ProviderId,
        fail_after_delta: bool,
        attempts: Arc<std::sync::atomic::AtomicU32>,
    }

    #[async_trait::async_trait]
    impl LlmSession for PartialStreamSession {
        async fn send(
            &self,
            _messages: Vec<StandardMessage>,
        ) -> Result<LlmResponse, ConnectorError> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(LlmResponse {
                provider_metadata: None,
                content: "complete".into(),
                finish_reason: Some("stop".into()),
                tokens_used: 1,
                usage: LlmUsage::reported(1, 1, 0),
                tool_calls: vec![],
            })
        }

        async fn send_with_tools(
            &self,
            messages: Vec<StandardMessage>,
            _tools: &[ToolDefinition],
        ) -> Result<LlmResponse, ConnectorError> {
            self.send(messages).await
        }

        async fn send_streaming_events_controlled(
            &self,
            _messages: Vec<StandardMessage>,
            _tools: &[ToolDefinition],
            _options: LlmRequestOptions,
            _cancellation: &tokio_util::sync::CancellationToken,
            events: ProviderEventSink,
        ) -> Result<LlmResponse, ConnectorError> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            events
                .emit(ProviderStreamEvent::TextDelta("partial".into()))
                .await;
            if self.fail_after_delta {
                Err(ConnectorError::StreamError(
                    "transport failed after a visible delta".into(),
                ))
            } else {
                Ok(LlmResponse {
                    provider_metadata: None,
                    content: "complete".into(),
                    finish_reason: Some("stop".into()),
                    tokens_used: 1,
                    usage: LlmUsage::reported(1, 1, 0),
                    tool_calls: vec![],
                })
            }
        }

        fn enforces_max_output_tokens(&self) -> bool {
            true
        }

        fn provider_id(&self) -> &ProviderId {
            &self.provider_id
        }
    }

    #[async_trait::async_trait]
    impl LlmProviderAdapter for PartialStreamAdapter {
        fn id(&self) -> &ProviderId {
            &self.id
        }

        fn name(&self) -> &str {
            "partial stream"
        }

        fn provider_type(&self) -> ProviderType {
            ProviderType::Cloud
        }

        async fn is_available(&self) -> bool {
            true
        }

        async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
            Ok(Box::new(PartialStreamSession {
                provider_id: self.id.clone(),
                fail_after_delta: self.fail_after_delta,
                attempts: Arc::clone(&self.attempts),
            }))
        }

        fn translate_to_provider(&self, message: &StandardMessage) -> serde_json::Value {
            serde_json::json!({"role": message.role, "content": message.content})
        }

        fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
            Some(StandardMessage::assistant(value.get("content")?.as_str()?))
        }
    }

    struct QualificationAdapter {
        id: ProviderId,
        provider_type: ProviderType,
        capabilities: ProviderCapabilities,
        model_id: String,
        error: Option<ConnectorError>,
        block: bool,
        attempts: Arc<std::sync::atomic::AtomicU32>,
    }

    struct QualificationSession {
        provider_id: ProviderId,
        model_id: String,
        error: Option<ConnectorError>,
        block: bool,
        attempts: Arc<std::sync::atomic::AtomicU32>,
    }

    #[async_trait::async_trait]
    impl LlmSession for QualificationSession {
        async fn send(
            &self,
            _messages: Vec<StandardMessage>,
        ) -> Result<LlmResponse, ConnectorError> {
            self.attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.block {
                std::future::pending::<()>().await;
            }
            if let Some(error) = &self.error {
                return Err(error.clone());
            }
            Ok(LlmResponse {
                provider_metadata: None,
                content: format!("ok from {}", self.provider_id),
                finish_reason: Some("stop".into()),
                tokens_used: 7,
                usage: LlmUsage::reported(5, 2, 0),
                tool_calls: vec![],
            })
        }

        async fn send_with_tools(
            &self,
            messages: Vec<StandardMessage>,
            _tools: &[ToolDefinition],
        ) -> Result<LlmResponse, ConnectorError> {
            self.send(messages).await
        }

        fn enforces_max_output_tokens(&self) -> bool {
            true
        }

        fn provider_id(&self) -> &ProviderId {
            &self.provider_id
        }

        fn model_id(&self) -> &str {
            &self.model_id
        }
    }

    #[async_trait::async_trait]
    impl LlmProviderAdapter for QualificationAdapter {
        fn id(&self) -> &ProviderId {
            &self.id
        }

        fn name(&self) -> &str {
            "Qualification"
        }

        fn provider_type(&self) -> ProviderType {
            self.provider_type.clone()
        }

        async fn is_available(&self) -> bool {
            true
        }

        async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
            Ok(Box::new(QualificationSession {
                provider_id: self.id.clone(),
                model_id: self.model_id.clone(),
                error: self.error.clone(),
                block: self.block,
                attempts: Arc::clone(&self.attempts),
            }))
        }

        fn capabilities(&self) -> ProviderCapabilities {
            self.capabilities.clone()
        }

        fn translate_to_provider(&self, msg: &StandardMessage) -> serde_json::Value {
            serde_json::json!({"role": msg.role, "content": msg.content})
        }

        fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
            Some(StandardMessage::user(value.get("content")?.as_str()?))
        }
    }

    fn qualification_adapter(
        id: &str,
        provider_type: ProviderType,
        model_id: &str,
        error: Option<ConnectorError>,
        attempts: Arc<std::sync::atomic::AtomicU32>,
    ) -> QualificationAdapter {
        QualificationAdapter {
            id: id.into(),
            provider_type,
            capabilities: ProviderCapabilities {
                tool_calls: true,
                prompt_cancellation: true,
                ..ProviderCapabilities::default()
            },
            model_id: model_id.into(),
            error,
            block: false,
            attempts,
        }
    }

    #[async_trait::async_trait]
    impl LlmProviderAdapter for ScriptedAdapter {
        fn id(&self) -> &ProviderId {
            &self.id
        }
        fn name(&self) -> &str {
            "Scripted"
        }
        fn provider_type(&self) -> ProviderType {
            ProviderType::Cloud
        }
        async fn is_available(&self) -> bool {
            self.available
        }
        async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
            if !self.available {
                return Err(ConnectorError::ProviderUnavailable(self.id.clone()));
            }
            Ok(Box::new(ScriptedSession {
                provider_id: self.id.clone(),
                fail_count: self.fail_count,
                transient: self.transient,
                attempts: self.attempts.clone(),
            }))
        }
        fn translate_to_provider(&self, msg: &StandardMessage) -> serde_json::Value {
            serde_json::json!({"role": msg.role, "content": msg.content})
        }
        fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
            Some(StandardMessage::user(
                value.get("content")?.as_str()?.to_string(),
            ))
        }
    }

    /// Records the options each request reaches the session with.
    struct OptionsRecordingAdapter {
        id: ProviderId,
        capabilities: ProviderCapabilities,
        seen: Arc<std::sync::Mutex<Vec<LlmRequestOptions>>>,
    }

    struct OptionsRecordingSession {
        provider_id: ProviderId,
        seen: Arc<std::sync::Mutex<Vec<LlmRequestOptions>>>,
    }

    #[async_trait::async_trait]
    impl LlmSession for OptionsRecordingSession {
        async fn send(
            &self,
            messages: Vec<StandardMessage>,
        ) -> Result<LlmResponse, ConnectorError> {
            self.send_with_options(messages, &[], LlmRequestOptions::default())
                .await
        }
        async fn send_with_tools(
            &self,
            messages: Vec<StandardMessage>,
            _tools: &[ToolDefinition],
        ) -> Result<LlmResponse, ConnectorError> {
            self.send(messages).await
        }
        async fn send_with_options(
            &self,
            _messages: Vec<StandardMessage>,
            _tools: &[ToolDefinition],
            options: LlmRequestOptions,
        ) -> Result<LlmResponse, ConnectorError> {
            self.seen.lock().unwrap().push(options);
            Ok(LlmResponse {
                provider_metadata: None,
                content: "ok".into(),
                finish_reason: Some("stop".into()),
                tokens_used: 1,
                usage: Default::default(),
                tool_calls: vec![],
            })
        }
        fn provider_id(&self) -> &ProviderId {
            &self.provider_id
        }
    }

    #[async_trait::async_trait]
    impl LlmProviderAdapter for OptionsRecordingAdapter {
        fn id(&self) -> &ProviderId {
            &self.id
        }
        fn name(&self) -> &str {
            "Recording"
        }
        fn provider_type(&self) -> ProviderType {
            ProviderType::Cloud
        }
        async fn is_available(&self) -> bool {
            true
        }
        async fn create_session(&self) -> Result<Box<dyn LlmSession>, ConnectorError> {
            Ok(Box::new(OptionsRecordingSession {
                provider_id: self.id.clone(),
                seen: self.seen.clone(),
            }))
        }
        fn capabilities(&self) -> ProviderCapabilities {
            self.capabilities.clone()
        }
        fn translate_to_provider(&self, msg: &StandardMessage) -> serde_json::Value {
            serde_json::json!({"role": msg.role, "content": msg.content})
        }
        fn translate_from_provider(&self, value: &serde_json::Value) -> Option<StandardMessage> {
            Some(StandardMessage::user(
                value.get("content")?.as_str()?.to_string(),
            ))
        }
    }

    #[test]
    fn options_keep_only_what_the_capabilities_support() {
        let asked = LlmRequestOptions {
            reasoning_effort: Some(ReasoningEffort::High),
            prompt_cache: true,
            ..Default::default()
        };
        let none = asked.resolved_for(&ProviderCapabilities::default());
        assert_eq!(none.reasoning_effort, None);
        assert_eq!(none.reasoning_parameter, ReasoningEffortParameter::None);
        assert!(!none.prompt_cache);

        let capable = ProviderCapabilities {
            prompt_caching: true,
            reasoning_effort: ReasoningEffortParameter::Reasoning,
            ..Default::default()
        };
        let kept = asked.resolved_for(&capable);
        assert_eq!(kept.reasoning_effort, Some(ReasoningEffort::High));
        assert_eq!(
            kept.reasoning_parameter,
            ReasoningEffortParameter::Reasoning
        );
        assert!(kept.prompt_cache);
        assert_eq!(
            "medium".parse::<ReasoningEffort>(),
            Ok(ReasoningEffort::Medium)
        );
        assert!("max".parse::<ReasoningEffort>().is_err());
    }

    #[tokio::test]
    async fn the_connector_resolves_effort_and_caching_per_serving_provider() {
        let connector = fast_connector();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        connector
            .register_provider(Arc::new(OptionsRecordingAdapter {
                id: "plain".into(),
                capabilities: ProviderCapabilities::default(),
                seen: seen.clone(),
            }))
            .unwrap();
        let asked = LlmRequestOptions {
            reasoning_effort: Some(ReasoningEffort::Low),
            prompt_cache: true,
            ..Default::default()
        };
        let cancellation = tokio_util::sync::CancellationToken::new();
        let send = |options: LlmRequestOptions| {
            let connector = &connector;
            let cancellation = &cancellation;
            async move {
                connector
                    .send_with_failover_controlled(
                        &"plain".into(),
                        vec![StandardMessage::user("hi")],
                        &[],
                        SendMode::NonStreaming,
                        options,
                        cancellation,
                    )
                    .await
                    .unwrap();
            }
        };
        send(asked).await;
        {
            let recorded = seen.lock().unwrap();
            assert_eq!(recorded[0].reasoning_effort, None, "unsupported: dropped");
            assert!(!recorded[0].prompt_cache);
        }

        // The operator declares the capabilities: the same request now
        // carries them, with the wire form the override names.
        connector.set_capability_overrides(
            &"plain".into(),
            CapabilityOverrides {
                prompt_caching: Some(true),
                reasoning_effort: Some(ReasoningEffortParameter::ReasoningEffort),
                ..Default::default()
            },
        );
        send(asked).await;
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded[1].reasoning_effort, Some(ReasoningEffort::Low));
        assert_eq!(
            recorded[1].reasoning_parameter,
            ReasoningEffortParameter::ReasoningEffort
        );
        assert!(recorded[1].prompt_cache);
    }

    fn fast_connector() -> AgentConnectorImpl {
        AgentConnectorImpl::new()
            .with_clock(Arc::new(NoopClock))
            .with_retry_policy(RetryPolicy {
                max_attempts: 3,
                base_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
            })
    }

    #[test]
    fn backoff_is_bounded_and_exponential() {
        let p = RetryPolicy {
            max_attempts: 10,
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(500),
        };
        assert_eq!(p.backoff_for(0), Duration::from_millis(100));
        assert_eq!(p.backoff_for(1), Duration::from_millis(200));
        assert_eq!(p.backoff_for(2), Duration::from_millis(400));
        // Capped at max_backoff.
        assert_eq!(p.backoff_for(3), Duration::from_millis(500));
        assert_eq!(p.backoff_for(60), Duration::from_millis(500));
    }

    #[test]
    fn error_classification() {
        assert!(is_transient(&ConnectorError::ProviderUnavailable(
            "x".into()
        )));
        assert!(is_transient(&ConnectorError::ConnectionFailed("x".into())));
        assert!(is_transient(&ConnectorError::StreamError("x".into())));
        assert!(!is_transient(&ConnectorError::ProtocolError("auth".into())));
    }

    #[tokio::test]
    async fn failover_send_to_secondary_on_primary_failure() {
        let connector = fast_connector();
        let primary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let secondary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        // Primary always fails (more failures than attempts allowed).
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "primary".into(),
                available: true,
                fail_count: 100,
                transient: true,
                attempts: primary_attempts.clone(),
            }))
            .unwrap();
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "secondary".into(),
                available: true,
                fail_count: 0,
                transient: true,
                attempts: secondary_attempts.clone(),
            }))
            .unwrap();
        connector.set_backup(&"primary".into(), &"secondary".into());

        let out = connector
            .send_with_failover(
                &"primary".into(),
                vec![StandardMessage::user("hi")],
                &[],
                SendMode::NonStreaming,
            )
            .await
            .expect("should fail over to secondary");
        assert_eq!(out.served_by, "secondary");
        assert_eq!(out.response.content, "ok from secondary");
        // Primary exhausted its retry budget before failover.
        assert_eq!(
            primary_attempts.load(std::sync::atomic::Ordering::SeqCst),
            3
        );
    }

    #[tokio::test]
    async fn transient_error_retried_then_succeeds() {
        let connector = fast_connector();
        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        // Fail twice (transient), succeed on the 3rd attempt.
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "p".into(),
                available: true,
                fail_count: 2,
                transient: true,
                attempts: attempts.clone(),
            }))
            .unwrap();

        let out = connector
            .send_with_failover(
                &"p".into(),
                vec![StandardMessage::user("hi")],
                &[],
                SendMode::NonStreaming,
            )
            .await
            .expect("transient errors should be retried");
        assert_eq!(out.served_by, "p");
        assert_eq!(out.attempts, 3);
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn permanent_error_not_retried() {
        let connector = fast_connector();
        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        // Permanent failure: must NOT be retried (single attempt), and no
        // backup is configured so the call fails.
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "p".into(),
                available: true,
                fail_count: 100,
                transient: false,
                attempts: attempts.clone(),
            }))
            .unwrap();

        let err = connector
            .send_with_failover(
                &"p".into(),
                vec![StandardMessage::user("hi")],
                &[],
                SendMode::NonStreaming,
            )
            .await
            .expect_err("permanent error should surface");
        assert!(matches!(err, ConnectorError::ProtocolError(_)));
        // Exactly one attempt — no retry on a permanent error.
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn permanent_error_still_fails_over() {
        let connector = fast_connector();
        let p_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let s_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "p".into(),
                available: true,
                fail_count: 100,
                transient: false, // permanent
                attempts: p_attempts.clone(),
            }))
            .unwrap();
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "s".into(),
                available: true,
                fail_count: 0,
                transient: true,
                attempts: s_attempts.clone(),
            }))
            .unwrap();
        connector.set_backup(&"p".into(), &"s".into());

        let out = connector
            .send_with_failover(
                &"p".into(),
                vec![StandardMessage::user("hi")],
                &[],
                SendMode::NonStreaming,
            )
            .await
            .expect("should fail over after permanent error on primary");
        assert_eq!(out.served_by, "s");
        // Primary tried exactly once (no retry), then failover.
        assert_eq!(p_attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn unavailable_primary_fails_over_without_burning_retries() {
        let connector = fast_connector();
        let p_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let s_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "p".into(),
                available: false, // unavailable
                fail_count: 0,
                transient: true,
                attempts: p_attempts.clone(),
            }))
            .unwrap();
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "s".into(),
                available: true,
                fail_count: 0,
                transient: true,
                attempts: s_attempts.clone(),
            }))
            .unwrap();
        connector.set_backup(&"p".into(), &"s".into());

        let out = connector
            .send_with_failover(
                &"p".into(),
                vec![StandardMessage::user("hi")],
                &[],
                SendMode::Streaming,
            )
            .await
            .expect("unavailable primary should fail over");
        assert_eq!(out.served_by, "s");
        // No session was created against the unavailable primary.
        assert_eq!(p_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn streaming_mode_respects_retry() {
        let connector = fast_connector();
        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(ScriptedAdapter {
                id: "p".into(),
                available: true,
                fail_count: 1,
                transient: true,
                attempts: attempts.clone(),
            }))
            .unwrap();
        let out = connector
            .send_with_failover(
                &"p".into(),
                vec![StandardMessage::user("hi")],
                &[],
                SendMode::Streaming,
            )
            .await
            .expect("streaming path should retry transient errors");
        assert_eq!(out.served_by, "p");
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn failover_chain_is_acyclic_and_ordered() {
        let connector = fast_connector();
        for id in ["a", "b", "c"] {
            connector
                .register_provider(Arc::new(ScriptedAdapter {
                    id: id.into(),
                    available: true,
                    fail_count: 0,
                    transient: true,
                    attempts: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                }))
                .unwrap();
        }
        connector.set_backup(&"a".into(), &"b".into());
        connector.set_backup(&"b".into(), &"c".into());
        // Introduce a cycle: c -> a. The chain must terminate.
        connector.set_backup(&"c".into(), &"a".into());
        let chain = connector.failover_chain(&"a".into());
        assert_eq!(
            chain,
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }

    #[tokio::test]
    async fn cancellation_stops_retry_and_failover_without_duplicate_side_effects() {
        let connector = fast_connector();
        let primary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let backup_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut primary = qualification_adapter(
            "primary",
            ProviderType::Cloud,
            "primary-model",
            None,
            Arc::clone(&primary_attempts),
        );
        primary.block = true;
        connector.register_provider(Arc::new(primary)).unwrap();
        connector
            .register_provider(Arc::new(qualification_adapter(
                "backup",
                ProviderType::Cloud,
                "backup-model",
                None,
                Arc::clone(&backup_attempts),
            )))
            .unwrap();
        connector.set_backup(&"primary".into(), &"backup".into());

        let cancellation = tokio_util::sync::CancellationToken::new();
        let cancellation_trigger = cancellation.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            cancellation_trigger.cancel();
        });
        let error = connector
            .send_with_failover_controlled(
                &"primary".into(),
                vec![StandardMessage::user("cancel me")],
                &[],
                SendMode::NonStreaming,
                LlmRequestOptions::default(),
                &cancellation,
            )
            .await
            .expect_err("cancellation must stop the whole failover chain");

        assert!(matches!(error, ConnectorError::Cancelled(_)));
        assert_eq!(
            primary_attempts.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(backup_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn visible_partial_stream_suppresses_retry_and_failover() {
        let connector = fast_connector();
        let primary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let backup_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(PartialStreamAdapter {
                id: "primary".into(),
                fail_after_delta: true,
                attempts: Arc::clone(&primary_attempts),
            }))
            .unwrap();
        connector
            .register_provider(Arc::new(PartialStreamAdapter {
                id: "backup".into(),
                fail_after_delta: false,
                attempts: Arc::clone(&backup_attempts),
            }))
            .unwrap();
        connector.set_backup(&"primary".into(), &"backup".into());
        let cancellation = tokio_util::sync::CancellationToken::new();
        let (events, mut received) = tokio::sync::mpsc::channel(4);

        let error = connector
            .send_with_failover_observed(
                &"primary".into(),
                vec![StandardMessage::user("stream once")],
                &[],
                FailoverControls {
                    mode: SendMode::Streaming,
                    options: LlmRequestOptions::default(),
                    cancellation: &cancellation,
                    observed_attempts: None,
                    max_attempts_per_provider: None,
                    events: Some(events),
                    degradation_session: None,
                    structured: None,
                },
            )
            .await
            .expect_err("visible partial output must stop replay");

        assert!(matches!(error, ConnectorError::PartialStream(_)));
        assert_eq!(
            received.recv().await,
            Some(ProviderStreamEvent::TextDelta("partial".into()))
        );
        assert_eq!(
            primary_attempts.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(backup_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_long_retry_after_is_returned_at_once_and_does_not_open_the_circuit() {
        let connector = fast_connector();
        let attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let limit = ConnectorError::rate_limited(
            "p".to_string(),
            "provider account has no credits: HTTP 402",
            None,
            Some(120_000),
        );
        connector
            .register_provider(Arc::new(qualification_adapter(
                "p",
                ProviderType::Cloud,
                "m",
                Some(limit.clone()),
                Arc::clone(&attempts),
            )))
            .unwrap();
        // More calls than the breaker's failure threshold.
        for call in 1..=8u32 {
            let error = connector
                .send_with_failover_controlled(
                    &"p".into(),
                    vec![StandardMessage::user("hello")],
                    &[],
                    SendMode::NonStreaming,
                    LlmRequestOptions::default(),
                    &tokio_util::sync::CancellationToken::new(),
                )
                .await
                .expect_err("the provider refuses");
            // The provider's own answer, retry-after included, every time.
            assert_eq!(error, limit, "call {call}");
            assert_eq!(
                attempts.load(std::sync::atomic::Ordering::SeqCst),
                call,
                "one provider request per call, no in-loop retry"
            );
        }
    }

    #[tokio::test]
    async fn incompatible_tool_backup_is_never_invoked() {
        let connector = fast_connector();
        let primary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let backup_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(qualification_adapter(
                "primary",
                ProviderType::Cloud,
                "primary-model",
                Some(ConnectorError::ConnectionFailed("offline".into())),
                Arc::clone(&primary_attempts),
            )))
            .unwrap();
        let mut backup = qualification_adapter(
            "backup",
            ProviderType::Cloud,
            "backup-model",
            None,
            Arc::clone(&backup_attempts),
        );
        backup.capabilities.tool_calls = false;
        connector.register_provider(Arc::new(backup)).unwrap();
        connector.set_backup(&"primary".into(), &"backup".into());
        let tools = vec![ToolDefinition {
            name: "read".into(),
            description: "read".into(),
            parameters: serde_json::json!({"type": "object"}),
        }];

        let error = connector
            .send_with_failover(
                &"primary".into(),
                vec![StandardMessage::user("use a tool")],
                &tools,
                SendMode::NonStreaming,
            )
            .await
            .expect_err("an incompatible backup must not receive the request");
        assert!(matches!(error, ConnectorError::ProviderUnavailable(_)));
        assert_eq!(backup_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn local_to_cloud_failover_requires_explicit_operator_opt_in() {
        let connector = fast_connector();
        let local_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let cloud_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(qualification_adapter(
                "local",
                ProviderType::Local,
                "local-model",
                Some(ConnectorError::ConnectionFailed("offline".into())),
                Arc::clone(&local_attempts),
            )))
            .unwrap();
        connector
            .register_provider(Arc::new(qualification_adapter(
                "cloud",
                ProviderType::Cloud,
                "cloud-model",
                None,
                Arc::clone(&cloud_attempts),
            )))
            .unwrap();
        connector.set_backup(&"local".into(), &"cloud".into());

        connector
            .send_with_failover(
                &"local".into(),
                vec![StandardMessage::user("private")],
                &[],
                SendMode::NonStreaming,
            )
            .await
            .expect_err("local data must not fail over to cloud by default");
        assert_eq!(cloud_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);

        connector.set_routing_policy(
            &"local".into(),
            ProviderRoutingPolicy {
                required_region: None,
                allow_local_to_cloud: true,
                tool_incompatible_primary: ToolIncompatiblePrimaryPolicy::default(),
            },
        );
        let outcome = connector
            .send_with_failover(
                &"local".into(),
                vec![StandardMessage::user("operator approved")],
                &[],
                SendMode::NonStreaming,
            )
            .await
            .expect("explicit opt-in should allow cloud failover");
        assert_eq!(outcome.served_by, "cloud");
        assert_eq!(outcome.model_id, "cloud-model");
    }

    #[tokio::test]
    async fn resilient_session_reports_actual_provider_model_and_attempts() {
        let connector = Arc::new(fast_connector());
        let primary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let backup_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(qualification_adapter(
                "primary",
                ProviderType::Cloud,
                "configured-primary",
                Some(ConnectorError::ConnectionFailed("offline".into())),
                Arc::clone(&primary_attempts),
            )))
            .unwrap();
        connector
            .register_provider(Arc::new(qualification_adapter(
                "backup",
                ProviderType::Cloud,
                "served-backup",
                None,
                Arc::clone(&backup_attempts),
            )))
            .unwrap();
        connector.set_backup(&"primary".into(), &"backup".into());

        let session = connector
            .connect_resilient(uuid::Uuid::new_v4(), &"primary".into())
            .await
            .unwrap();
        assert_eq!(session.model_id(), "configured-primary");
        assert_eq!(session.max_provider_attempts(), 2);
        assert!(
            !session.handles_retries(),
            "the executor owns retry rounds; this session owns one compatible failover attempt per provider"
        );
        session
            .send(vec![StandardMessage::user("hello")])
            .await
            .unwrap();
        assert_eq!(
            session.last_attribution(),
            Some(("backup".into(), "served-backup".into()))
        );
        assert_eq!(session.last_attempts(), Some(2));
    }

    #[tokio::test]
    async fn register_and_connect() {
        let connector = AgentConnectorImpl::new();
        let adapter = Arc::new(MockAdapter {
            id: "openai".into(),
            available: true,
        });
        connector.register_provider(adapter).unwrap();

        let agent_id = uuid::Uuid::new_v4();
        let session = connector.connect(agent_id, &"openai".into()).await.unwrap();
        assert!(
            !session.enforces_max_output_tokens(),
            "external adapters must opt in before the kernel trusts a hard bound"
        );
        let resp = session
            .send(vec![StandardMessage::user("hi")])
            .await
            .unwrap();
        assert_eq!(resp.content, "response");
    }

    #[tokio::test]
    async fn connect_unavailable_fails() {
        let connector = AgentConnectorImpl::new();
        let adapter = Arc::new(MockAdapter {
            id: "openai".into(),
            available: false,
        });
        connector.register_provider(adapter).unwrap();

        let agent_id = uuid::Uuid::new_v4();
        let result = connector.connect(agent_id, &"openai".into()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn failover_to_backup() {
        let connector = AgentConnectorImpl::new();
        let primary = Arc::new(MockAdapter {
            id: "openai".into(),
            available: false,
        });
        let backup = Arc::new(MockAdapter {
            id: "anthropic".into(),
            available: true,
        });
        connector.register_provider(primary).unwrap();
        connector.register_provider(backup).unwrap();
        connector.set_backup(&"openai".into(), &"anthropic".into());

        let agent_id = uuid::Uuid::new_v4();
        let session = connector.connect(agent_id, &"openai".into()).await.unwrap();
        assert_eq!(session.provider_id(), "anthropic");
    }

    #[tokio::test]
    async fn list_providers_returns_registered() {
        let connector = AgentConnectorImpl::new();
        connector
            .register_provider(Arc::new(MockAdapter {
                id: "openai".into(),
                available: true,
            }))
            .unwrap();
        connector
            .register_provider(Arc::new(MockAdapter {
                id: "local".into(),
                available: true,
            }))
            .unwrap();
        let providers = connector.list_providers();
        assert_eq!(providers.len(), 2);
    }

    #[test]
    fn provider_replay_metadata_round_trips_with_bounds_and_debug_redaction() {
        let metadata = ProviderMessageMetadata::new(
            "gemini".into(),
            "fixture-model".into(),
            serde_json::json!({"parts": [{"text": "ok", "thoughtSignature": "opaque-secret"}],
                "tool_call_ids": []}),
        )
        .unwrap();
        let mut message = StandardMessage::assistant("ok");
        message.provider_metadata = Some(metadata.clone());
        let encoded = serde_json::to_vec(&message).unwrap();
        assert_eq!(
            serde_json::from_slice::<StandardMessage>(&encoded).unwrap(),
            message
        );
        assert!(!format!("{metadata:?}").contains("opaque-secret"));
        assert!(validate_provider_history(&[message.clone()], "gemini", "fixture-model").is_ok());
        assert!(validate_provider_history(&[message.clone()], "other", "fixture-model").is_err());
        assert!(validate_provider_history(&[message], "gemini", "other-model").is_err());
        let legacy: StandardMessage = serde_json::from_value(serde_json::json!({
            "role": "assistant", "content": "legacy", "tool_calls": null, "tool_call_id": null
        }))
        .unwrap();
        assert!(legacy.provider_metadata.is_none());
        for payload in [
            serde_json::json!([]),
            serde_json::json!({"x": "🦀".repeat(70_000)}),
        ] {
            assert!(
                ProviderMessageMetadata::new("gemini".into(), "model".into(), payload.clone())
                    .is_err()
            );
            assert!(
                serde_json::from_value::<ProviderMessageMetadata>(serde_json::json!({
                    "provider_id": "gemini", "model_id": "model", "payload": payload
                }))
                .is_err()
            );
        }
        assert!(
            ProviderMessageMetadata::new("".into(), "model".into(), serde_json::json!({})).is_err()
        );
    }

    #[tokio::test]
    async fn native_replay_history_does_not_reach_an_incompatible_backup() {
        let connector = fast_connector();
        let primary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let backup_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        connector
            .register_provider(Arc::new(qualification_adapter(
                "primary",
                ProviderType::Cloud,
                "primary-model",
                Some(ConnectorError::service_unavailable(
                    "primary".into(),
                    "fixture",
                    None,
                )),
                primary_attempts.clone(),
            )))
            .unwrap();
        connector
            .register_provider(Arc::new(qualification_adapter(
                "backup",
                ProviderType::Cloud,
                "backup-model",
                None,
                backup_attempts.clone(),
            )))
            .unwrap();
        connector.set_backup(&"primary".into(), &"backup".into());
        let mut history = StandardMessage::assistant("previous native output");
        history.provider_metadata = Some(
            ProviderMessageMetadata::new(
                "primary".into(),
                "primary-model".into(),
                serde_json::json!({"parts": [{"text": "previous native output"}]}),
            )
            .unwrap(),
        );
        let error = connector
            .send_with_failover(
                &"primary".into(),
                vec![history],
                &[],
                SendMode::NonStreaming,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ConnectorError::ProtocolError(_)));
        assert!(primary_attempts.load(std::sync::atomic::Ordering::SeqCst) > 0);
        assert_eq!(backup_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    fn policy_tools() -> Vec<ToolDefinition> {
        vec![ToolDefinition {
            name: "lookup".into(),
            description: "bounded lookup".into(),
            parameters: serde_json::json!({"type":"object","properties":{}}),
        }]
    }

    #[tokio::test]
    async fn primary_tool_reject_starts_neither_primary_nor_backup_io() {
        let connector = fast_connector();
        let primary_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let backup_attempts = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut primary = qualification_adapter(
            "primary",
            ProviderType::Cloud,
            "primary-model",
            None,
            primary_attempts.clone(),
        );
        primary.capabilities.tool_calls = false;
        connector.register_provider(Arc::new(primary)).unwrap();
        connector
            .register_provider(Arc::new(qualification_adapter(
                "backup",
                ProviderType::Cloud,
                "backup-model",
                None,
                backup_attempts.clone(),
            )))
            .unwrap();
        connector.set_backup(&"primary".into(), &"backup".into());
        connector.set_routing_policy(
            &"primary".into(),
            ProviderRoutingPolicy {
                tool_incompatible_primary: ToolIncompatiblePrimaryPolicy::Reject,
                ..Default::default()
            },
        );
        let error = connector
            .send_with_failover(
                &"primary".into(),
                vec![StandardMessage::user("private prompt")],
                &policy_tools(),
                SendMode::NonStreaming,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ConnectorError::ToolIncompatiblePrimary(_)));
        assert!(!error.to_string().contains("private prompt"));
        assert_eq!(
            primary_attempts.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(backup_attempts.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn primary_tool_default_reports_once_per_logical_session() {
        let connector = Arc::new(fast_connector());
        let audit = Arc::new(crate::observability::ObservabilityEngineImpl::new());
        connector.set_degradation_audit_sink(audit.clone());
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let mut adapter = qualification_adapter(
            "primary",
            ProviderType::Cloud,
            "fixture-model",
            None,
            calls.clone(),
        );
        adapter.capabilities.tool_calls = false;
        connector.register_provider(Arc::new(adapter)).unwrap();
        let owner = uuid::Uuid::new_v4();
        let session = connector
            .connect_resilient(owner, &"primary".into())
            .await
            .unwrap();
        let tools = policy_tools();
        assert!(session.tool_prompt_overhead(&tools) > 0);
        for _ in 0..3 {
            session
                .send_with_tools(vec![StandardMessage::user("hello")], &tools)
                .await
                .unwrap();
            let record = session.last_tool_degradation().unwrap();
            assert_eq!(record.provider_id, "primary");
            assert_eq!(record.model_id, "fixture-model");
            assert_eq!(record.dropped_tool_count, 1);
        }
        use crate::observability::ObservabilityEngine;
        let records = audit.get_activity_log(owner, None);
        assert_eq!(
            records
                .iter()
                .filter(|record| record.action_type == "provider_tool_degradation")
                .count(),
            1
        );
        let record: ProviderToolDegradation =
            serde_json::from_str(&records[0].description).unwrap();
        assert_eq!(record.model_id, "fixture-model");
        session
            .send(vec![StandardMessage::user("no tools")])
            .await
            .unwrap();
        assert!(session.last_tool_degradation().is_none());
        let health = connector.list_providers();
        assert_eq!(
            health[0].routing_policy.tool_incompatible_primary,
            ToolIncompatiblePrimaryPolicy::DegradedShim
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn primary_tool_native_support_produces_no_degradation() {
        let connector = Arc::new(fast_connector());
        let audit = Arc::new(crate::observability::ObservabilityEngineImpl::new());
        connector.set_degradation_audit_sink(audit.clone());
        connector
            .register_provider(Arc::new(qualification_adapter(
                "native",
                ProviderType::Cloud,
                "native-model",
                None,
                Arc::new(std::sync::atomic::AtomicU32::new(0)),
            )))
            .unwrap();
        let owner = uuid::Uuid::new_v4();
        let session = connector
            .connect_resilient(owner, &"native".into())
            .await
            .unwrap();
        session
            .send_with_tools(vec![StandardMessage::user("hello")], &policy_tools())
            .await
            .unwrap();
        assert!(session.last_tool_degradation().is_none());
        assert_eq!(session.tool_prompt_overhead(&policy_tools()), 0);
        use crate::observability::ObservabilityEngine;
        assert!(audit.get_activity_log(owner, None).is_empty());
    }
}

#[cfg(test)]
mod capability_tests {
    use super::*;

    #[test]
    fn capabilities_written_before_the_new_fields_still_deserialize() {
        let legacy = serde_json::json!({
            "native_streaming": true, "tool_calls": true, "parallel_tool_calls": false,
            "vision": false, "audio": false, "prompt_cancellation": true,
            "model_discovery": false, "api_family": "openai-v1", "data_regions": []
        });
        let capabilities: ProviderCapabilities = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(capabilities.context_window, None);
        assert_eq!(capabilities.max_output_tokens, None);
        assert!(!capabilities.forced_tool_choice);
        assert!(!capabilities.json_schema_output);
        assert!(!capabilities.reasoning_content);
        // Unset additions are not serialized, so the stored shape is unchanged.
        assert_eq!(serde_json::to_value(&capabilities).unwrap(), legacy);

        let degradation: ProviderToolDegradation = serde_json::from_value(serde_json::json!({
            "provider_id": "p", "model_id": "m", "dropped_tool_count": 3
        }))
        .unwrap();
        assert_eq!(degradation.tier, ToolCallTier::Prompt);
    }

    #[test]
    fn an_ordered_schema_keeps_its_property_order_and_knows_whether_it_is_strict() {
        let text = r#"{"type":"object","properties":{"summary":{"type":"string"},"steps":{"type":"array","minItems":1,"items":{"type":"object","properties":{"title":{"type":"string"},"detail":{"type":"string","maxLength":200}},"required":["title","detail"],"additionalProperties":false}}},"required":["summary","steps"],"additionalProperties":false}"#;
        let output = StructuredOutput::from_ordered_text("plan", text).unwrap();
        assert!(output.strict);
        // Sent as written; `serde_json::Value` alone would sort the keys.
        assert_eq!(serde_json::to_string(&output.wire_schema()).unwrap(), text);
        assert_ne!(output.schema.to_string(), text);
        assert_eq!(
            output.schema["properties"]["steps"]["minItems"],
            serde_json::json!(1)
        );

        // Bounds can be removed for a dialect that rejects them; nothing
        // else moves, and the count says what was dropped.
        let (lowered, removed) = output.without_bounds();
        assert_eq!(removed, 2);
        assert_eq!(
            serde_json::to_string(&lowered.wire_schema()).unwrap(),
            text.replace(r#""minItems":1,"#, "")
                .replace(r#","maxLength":200"#, "")
        );
        assert!(lowered.strict);
        assert_eq!(lowered.without_bounds().1, 0);

        // An unordered schema is sent sorted, as before, and is not strict
        // unless it says so.
        let loose = StructuredOutput::new(
            "loose",
            serde_json::json!({"type":"object","properties":{"b":{"type":"string"}}}),
        );
        assert!(!loose.strict && loose.ordered.is_none());
        assert!(!schema_is_strict(&loose.schema));
        assert!(!schema_is_strict(&serde_json::json!({
            "type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"}},
            "required":["a"],"additionalProperties":false
        })));
    }

    #[test]
    fn a_property_named_like_a_bound_keyword_is_not_removed() {
        let output = StructuredOutput::from_ordered_text(
            "limits",
            r#"{"type":"object","properties":{"minimum":{"type":"number","minimum":0},"maxItems":{"type":"integer"}},"required":["minimum","maxItems"],"additionalProperties":false}"#,
        )
        .unwrap();
        let (lowered, removed) = output.without_bounds();
        assert_eq!(removed, 1);
        assert_eq!(
            serde_json::to_string(&lowered.wire_schema()).unwrap(),
            r#"{"type":"object","properties":{"minimum":{"type":"number"},"maxItems":{"type":"integer"}},"required":["minimum","maxItems"],"additionalProperties":false}"#
        );
    }

    #[test]
    fn tier_selection_follows_capabilities_unless_configured() {
        let native = ProviderCapabilities {
            tool_calls: true,
            json_schema_output: true,
            ..Default::default()
        };
        let constrained = ProviderCapabilities {
            json_schema_output: true,
            ..Default::default()
        };
        let plain = ProviderCapabilities::default();
        assert_eq!(
            ToolCallTier::select(ToolMode::Auto, &native),
            ToolCallTier::Native
        );
        assert_eq!(
            ToolCallTier::select(ToolMode::Auto, &constrained),
            ToolCallTier::JsonSchema
        );
        assert_eq!(
            ToolCallTier::select(ToolMode::Auto, &plain),
            ToolCallTier::Prompt
        );
        for capabilities in [&native, &constrained, &plain] {
            assert_eq!(
                ToolCallTier::select(ToolMode::Native, capabilities),
                ToolCallTier::Native
            );
            assert_eq!(
                ToolCallTier::select(ToolMode::JsonSchema, capabilities),
                ToolCallTier::JsonSchema
            );
            assert_eq!(
                ToolCallTier::select(ToolMode::Prompt, capabilities),
                ToolCallTier::Prompt
            );
        }
        assert_eq!(
            serde_json::to_value(ToolMode::JsonSchema).unwrap(),
            serde_json::json!("json-schema")
        );
    }

    #[test]
    fn context_budget_is_clamped_only_when_it_exceeds_the_usable_window() {
        let budget = |configured, window, reserve, bytes_per_token| {
            clamp_context_budget(configured, window, reserve, bytes_per_token)
                .map(|clamp| clamp.budget)
        };
        // Unknown window: nothing to clamp to.
        assert_eq!(budget(65_536, None, 4_096, 1), None);
        assert_eq!(budget(65_536, Some(0), 4_096, 1), None);
        // Fits with the completion allowance: untouched.
        assert_eq!(budget(8_000, Some(16_384), 4_096, 1), None);
        assert_eq!(budget(12_288, Some(16_384), 4_096, 1), None);
        // Too large: the prompt budget is the window minus the allowance.
        let clamp = clamp_context_budget(65_536, Some(16_384), 4_096, 1).unwrap();
        assert_eq!(clamp.budget, 12_288);
        assert_eq!(clamp.prompt_tokens, 12_288);
        assert_eq!(clamp.configured, 65_536);
        assert_eq!(clamp.context_window, 16_384);
        // Fits the window but not alongside the allowance.
        assert_eq!(budget(16_000, Some(16_384), 4_096, 1), Some(12_288));
        // An unbounded budget (0) is bounded by a known window.
        assert_eq!(budget(0, Some(8_192), 1_024, 1), Some(7_168));
        // The allowance never takes more than half of a small window.
        assert_eq!(budget(65_536, Some(4_096), 4_096, 1), Some(2_048));
        assert_eq!(budget(65_536, Some(1), 4_096, 1), Some(1));
        // The byte budget scales with the assumed bytes per token; 0 is 1.
        let scaled = clamp_context_budget(65_536, Some(16_384), 4_096, 3).unwrap();
        assert_eq!(scaled.budget, 36_864);
        assert_eq!(scaled.prompt_tokens, 12_288);
        assert_eq!(budget(36_864, Some(16_384), 4_096, 3), None);
        assert_eq!(budget(65_536, Some(16_384), 4_096, 0), Some(12_288));
        assert_eq!(budget(0, Some(u32::MAX), 0, 8), Some(u32::MAX));
    }

    #[tokio::test]
    async fn event_sink_withholds_leading_thinking_and_flushes_held_text() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(16);
        let sink = ProviderEventSink::new(sender).with_thinking_filter();
        for delta in [
            "<thi",
            "nk>secret {\"tool\":\"x\"}",
            "</thi",
            "nk>\nHello",
            " world",
            " <",
        ] {
            sink.emit(ProviderStreamEvent::TextDelta(delta.into()))
                .await;
        }
        sink.finish().await;
        let mut seen = String::new();
        while let Ok(ProviderStreamEvent::TextDelta(text)) = receiver.try_recv() {
            seen.push_str(&text);
        }
        assert_eq!(seen, "Hello world <");
        assert!(sink.has_emitted());

        // A stream that is only reasoning publishes nothing at all.
        let (sender, mut receiver) = tokio::sync::mpsc::channel(4);
        let sink = ProviderEventSink::new(sender).with_thinking_filter();
        sink.emit(ProviderStreamEvent::TextDelta(
            "<think>only thoughts".into(),
        ))
        .await;
        sink.finish().await;
        assert!(receiver.try_recv().is_err());
        assert!(!sink.has_emitted());
    }

    #[test]
    fn tool_history_is_flattened_to_text_for_the_constrained_tier() {
        let mut call_turn = StandardMessage::assistant("");
        call_turn.tool_calls = Some(vec![ToolCall::new(
            "schema_call_1",
            "read_file",
            serde_json::json!({"path": "a"}),
        )]);
        let flattened = flatten_tool_history(&[
            StandardMessage::system("sys"),
            StandardMessage::user("read a and b"),
            call_turn,
            StandardMessage::tool_result("schema_call_1", "contents of a"),
            StandardMessage::tool_result("schema_call_2", "contents of b"),
            StandardMessage::assistant("done"),
        ]);
        let roles: Vec<&str> = flattened.iter().map(|m| m.role.as_str()).collect();
        assert_eq!(
            roles,
            vec!["system", "user", "assistant", "user", "assistant"]
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&flattened[2].content).unwrap(),
            serde_json::json!({"tool": "read_file", "arguments": {"path": "a"}})
        );
        assert!(flattened.iter().all(|m| m.tool_calls.is_none()));
        assert!(flattened[3]
            .content
            .contains("Tool result (schema_call_1):\ncontents of a"));
        assert!(flattened[3]
            .content
            .contains("Tool result (schema_call_2):\ncontents of b"));
    }
}
