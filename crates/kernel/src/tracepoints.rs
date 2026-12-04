//! Trace spans for agent turns, exported over OpenTelemetry.
//!
//! Linux analogue: static tracepoints (`include/trace/events/`) consumed by an
//! external collector. The kernel emits one span tree per turn following the
//! OpenTelemetry GenAI semantic conventions, plus `starlings.*` attributes
//! for what only this kernel knows (gate decisions, policy version, budgets,
//! the run receipt).
//!
//! The span layer is compiled only with the `otel` cargo feature; without it
//! every function here is a no-op. It is off at run time unless configured.
//! Spans never carry prompts, completions, tool arguments or tool results
//! unless `otel.capture_content` is set, and export runs on its own thread
//! behind a bounded queue, so a slow or absent collector cannot affect a turn.

use crate::config::OtelConfig;
use crate::execution::ProviderCallObservation;
use crate::receipt::RunReceipt;

/// Version of the OpenTelemetry semantic conventions the attribute names
/// below follow. The GenAI conventions are still marked *Development*
/// upstream, so names may change; a bump is an edit to this file only.
pub const GENAI_SEMCONV_VERSION: &str = "1.37.0";
/// Schema URL reported on the instrumentation scope.
pub const GENAI_SEMCONV_SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.37.0";
/// Instrumentation scope name.
pub const INSTRUMENTATION_SCOPE: &str = "starlings.kernel";
/// Default `service.name`.
pub const DEFAULT_SERVICE_NAME: &str = "starlings";

/// Span and attribute names. Tests assert against these constants.
pub mod attr {
    /// `gen_ai.operation.name` value and span-name prefix of a turn.
    pub const OP_INVOKE_AGENT: &str = "invoke_agent";
    /// `gen_ai.operation.name` value and span-name prefix of a provider call.
    pub const OP_CHAT: &str = "chat";
    /// `gen_ai.operation.name` value and span-name prefix of a tool call.
    pub const OP_EXECUTE_TOOL: &str = "execute_tool";

    /// Operation being performed.
    pub const GEN_AI_OPERATION_NAME: &str = "gen_ai.operation.name";
    /// Agent id.
    pub const GEN_AI_AGENT_ID: &str = "gen_ai.agent.id";
    /// Agent name.
    pub const GEN_AI_AGENT_NAME: &str = "gen_ai.agent.name";
    /// Provider that served the request.
    pub const GEN_AI_PROVIDER_NAME: &str = "gen_ai.provider.name";
    /// Model requested.
    pub const GEN_AI_REQUEST_MODEL: &str = "gen_ai.request.model";
    /// Model that answered.
    pub const GEN_AI_RESPONSE_MODEL: &str = "gen_ai.response.model";
    /// Prompt tokens.
    pub const GEN_AI_USAGE_INPUT_TOKENS: &str = "gen_ai.usage.input_tokens";
    /// Completion tokens.
    pub const GEN_AI_USAGE_OUTPUT_TOKENS: &str = "gen_ai.usage.output_tokens";
    /// Conversation id.
    pub const GEN_AI_CONVERSATION_ID: &str = "gen_ai.conversation.id";
    /// Tool name.
    pub const GEN_AI_TOOL_NAME: &str = "gen_ai.tool.name";
    /// Tool call id.
    pub const GEN_AI_TOOL_CALL_ID: &str = "gen_ai.tool.call.id";
    /// Error class of a failed operation.
    pub const ERROR_TYPE: &str = "error.type";

    /// Opt-in content: input messages.
    pub const GEN_AI_INPUT_MESSAGES: &str = "gen_ai.input.messages";
    /// Opt-in content: output messages.
    pub const GEN_AI_OUTPUT_MESSAGES: &str = "gen_ai.output.messages";
    /// Opt-in content: tool call arguments.
    pub const GEN_AI_TOOL_CALL_ARGUMENTS: &str = "gen_ai.tool.call.arguments";
    /// Opt-in content: tool call result (the 200-character display preview).
    pub const GEN_AI_TOOL_CALL_RESULT: &str = "gen_ai.tool.call.result";

    /// Gate verdict: `allowed`, `denied` or `not_evaluated`.
    pub const STARLINGS_GATE_DECISION: &str = "starlings.gate.decision";
    /// Gate reason for a call that was not allowed (resources are hashed).
    pub const STARLINGS_GATE_REASON: &str = "starlings.gate.reason";
    /// Policy version digest the turn ran under.
    pub const STARLINGS_POLICY_VERSION: &str = "starlings.policy.version";
    /// Capabilities the tool's declaration requires.
    pub const STARLINGS_TOOL_REQUIRED_CAPABILITIES: &str = "starlings.tool.required_capabilities";
    /// Approval policy whose grant the call consumed.
    pub const STARLINGS_TOOL_APPROVAL_USED: &str = "starlings.tool.approval_used";
    /// Action class the kernel assigned to a browser tool call.
    pub const STARLINGS_BROWSER_ACTION_CLASS: &str = "starlings.browser.action_class";
    /// Tool-calling tier of a provider call or turn.
    pub const STARLINGS_TOOL_CALL_TIER: &str = "starlings.tool_call.tier";
    /// Provider requests made by the turn.
    pub const STARLINGS_BUDGET_STEPS: &str = "starlings.budget.steps";
    /// Tool calls made by the turn.
    pub const STARLINGS_BUDGET_TOOL_CALLS: &str = "starlings.budget.tool_calls";
    /// Tokens charged to the turn.
    pub const STARLINGS_BUDGET_TOKENS: &str = "starlings.budget.tokens";
    /// Estimated cost of the turn in micro-USD.
    pub const STARLINGS_BUDGET_COST_MICRO_USD: &str = "starlings.budget.cost_micro_usd";
    /// Malformed tool calls in the turn.
    pub const STARLINGS_MALFORMED_TOOL_CALLS: &str = "starlings.tool_call.malformed";
    /// Id of the turn's run receipt.
    pub const STARLINGS_RECEIPT_ID: &str = "starlings.receipt.id";
    /// Whether the receipt was signed and stored.
    pub const STARLINGS_RECEIPT_STORED: &str = "starlings.receipt.stored";
    /// Request id of the turn.
    pub const STARLINGS_REQUEST_ID: &str = "starlings.request.id";
    /// How the turn ended (the receipt's stop reason).
    pub const STARLINGS_STOP_REASON: &str = "starlings.stop.reason";
    /// Agent this agent was cloned from.
    pub const STARLINGS_PARENT_AGENT_ID: &str = "starlings.parent.agent.id";
    /// Receipt of the delegating run.
    pub const STARLINGS_PARENT_RECEIPT_ID: &str = "starlings.parent.receipt.id";
}

/// Identity of a turn, supplied when its root span starts.
#[cfg_attr(not(feature = "otel"), allow(dead_code))]
pub(crate) struct TurnSpanMeta<'a> {
    pub agent_id: &'a str,
    pub agent_name: &'a str,
    pub provider_id: &'a str,
    pub model_id: &'a str,
    pub conversation_id: &'a str,
    pub request_id: &'a str,
    pub receipt_id: &'a str,
    pub policy_version: &'a str,
    pub parent_agent_id: Option<&'a str>,
    pub parent_receipt_id: Option<&'a str>,
    pub user_message: &'a str,
}

/// One finished tool call.
#[cfg_attr(not(feature = "otel"), allow(dead_code))]
pub(crate) struct ToolSpanData<'a> {
    pub call_id: &'a str,
    pub decision: &'a str,
    pub reason: Option<&'a str>,
    pub required_capabilities: &'a [String],
    pub approval_used: Option<&'a str>,
    pub result_preview: &'a str,
    pub browser_action_class: Option<&'a str>,
}

/// Effective exporter settings after environment overrides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedOtelConfig {
    /// Full traces URL (`<endpoint>/v1/traces`).
    pub traces_url: String,
    /// Request headers.
    pub headers: Vec<(String, String)>,
    /// `service.name`.
    pub service_name: String,
    /// Record content on spans.
    pub capture_content: bool,
    /// Bounded export queue length.
    pub max_queue_size: usize,
    /// Per-export HTTP timeout.
    pub export_timeout: std::time::Duration,
}

/// Resolve the file configuration against the standard `OTEL_*` variables,
/// read through `env`. Returns `None` when export is off: not enabled in the
/// file and no `OTEL_EXPORTER_OTLP_ENDPOINT`, or enabled with no endpoint.
pub fn resolve_otel_config(
    config: &OtelConfig,
    env: impl Fn(&str) -> Option<String>,
) -> Option<ResolvedOtelConfig> {
    let non_empty = |value: Option<String>| value.filter(|value| !value.trim().is_empty());
    let env_endpoint = non_empty(env("OTEL_EXPORTER_OTLP_ENDPOINT"));
    if !config.enabled && env_endpoint.is_none() {
        return None;
    }
    let endpoint = env_endpoint.or_else(|| non_empty(config.endpoint.clone()))?;
    let mut headers: Vec<(String, String)> = config
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    if let Some(raw) = non_empty(env("OTEL_EXPORTER_OTLP_HEADERS")) {
        // W3C Baggage-style list: `name=value,name2=value2`.
        for pair in raw.split(',') {
            if let Some((name, value)) = pair.split_once('=') {
                let name = name.trim().to_string();
                headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(&name));
                headers.push((name, value.trim().to_string()));
            }
        }
    }
    Some(ResolvedOtelConfig {
        traces_url: format!("{}/v1/traces", endpoint.trim().trim_end_matches('/')),
        headers,
        service_name: non_empty(env("OTEL_SERVICE_NAME"))
            .or_else(|| non_empty(config.service_name.clone()))
            .unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string()),
        capture_content: config.capture_content,
        max_queue_size: config.max_queue_size.max(1),
        export_timeout: std::time::Duration::from_secs(config.export_timeout_seconds.max(1)),
    })
}

#[cfg(not(feature = "otel"))]
pub(crate) use disabled::{Tracepoints, TurnSpanLink, TurnSpans};
#[cfg(feature = "otel")]
pub(crate) use enabled::{Tracepoints, TurnSpanLink, TurnSpans};

#[cfg(feature = "otel")]
pub use enabled::OtlpHttpSpanExporter;

#[cfg(not(feature = "otel"))]
mod disabled {
    use super::*;

    /// Span layer stand-in for builds without the `otel` feature.
    pub(crate) struct Tracepoints;
    /// Never constructed without the `otel` feature.
    #[derive(Clone)]
    pub(crate) struct TurnSpanLink;
    /// Never constructed without the `otel` feature.
    pub(crate) struct TurnSpans;

    impl Tracepoints {
        pub(crate) fn disabled() -> Self {
            Self
        }
        pub(crate) fn from_config(config: &OtelConfig) -> Self {
            if resolve_otel_config(config, |name| std::env::var(name).ok()).is_some() {
                tracing::warn!(
                    target: "starlings::otel",
                    "OpenTelemetry export is configured but this build lacks the `otel` feature; no spans are exported"
                );
            }
            Self
        }
        pub(crate) fn begin_turn(
            &self,
            _meta: TurnSpanMeta<'_>,
            _parent: Option<TurnSpanLink>,
        ) -> Option<TurnSpans> {
            None
        }
        pub(crate) fn shutdown(&self) {}
    }

    impl TurnSpans {
        pub(crate) fn link(&self) -> TurnSpanLink {
            TurnSpanLink
        }
        pub(crate) fn chat_started(&self, _model_id: &str) {}
        pub(crate) fn chat_finished(&self, _call: &ProviderCallObservation<'_>) {}
        pub(crate) fn tool_started(&self, _name: &str, _arguments: &str) {}
        pub(crate) fn tool_finished(&self, _data: ToolSpanData<'_>) {}
        pub(crate) fn finish(&self, _receipt: &RunReceipt, _stored: bool) {}
    }
}

#[cfg(feature = "otel")]
mod enabled {
    use std::sync::Mutex;
    use std::time::Duration;

    use opentelemetry::trace::{
        Span as _, SpanContext, SpanKind, Status, TraceContextExt, Tracer as _, TracerProvider as _,
    };
    use opentelemetry::{Context, InstrumentationScope, KeyValue};
    use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
    use opentelemetry_sdk::trace::{
        BatchConfigBuilder, BatchSpanProcessor, SdkTracer, SdkTracerProvider, SpanData,
        SpanExporter,
    };
    use opentelemetry_sdk::Resource;

    use super::*;

    /// OTLP/HTTP protobuf span exporter on the workspace `reqwest` client.
    ///
    /// It posts `ExportTraceServiceRequest` messages (prost-generated by
    /// `opentelemetry-proto`, so no `protoc` at build time) to
    /// `<endpoint>/v1/traces`. The batch span processor calls it from its own
    /// plain thread, which is where the blocking HTTP client is created and
    /// used; it must not be driven from an async runtime thread.
    #[derive(Debug)]
    pub struct OtlpHttpSpanExporter {
        traces_url: String,
        headers: Vec<(String, String)>,
        timeout: Duration,
        resource: opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema,
        client: std::sync::OnceLock<Result<reqwest::blocking::Client, String>>,
    }

    impl OtlpHttpSpanExporter {
        /// Build an exporter for resolved settings. No connection is made
        /// until the first export.
        pub fn new(config: &ResolvedOtelConfig) -> Self {
            Self {
                traces_url: config.traces_url.clone(),
                headers: config.headers.clone(),
                timeout: config.export_timeout,
                resource: Default::default(),
                client: std::sync::OnceLock::new(),
            }
        }

        fn post(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            use prost::Message as _;
            let client = self
                .client
                .get_or_init(|| {
                    reqwest::blocking::Client::builder()
                        .timeout(self.timeout)
                        .build()
                        .map_err(|error| error.to_string())
                })
                .as_ref()
                .map_err(|error| OTelSdkError::InternalFailure(error.clone()))?;
            let request = opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest {
                resource_spans:
                    opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope(
                        batch,
                        &self.resource,
                    ),
            };
            let mut builder = client
                .post(&self.traces_url)
                .header("content-type", "application/x-protobuf")
                .body(request.encode_to_vec());
            for (name, value) in &self.headers {
                builder = builder.header(name, value);
            }
            // Error text is limited to the status or transport class; header
            // values (collector credentials) are never echoed.
            let response = builder.send().map_err(|error| {
                OTelSdkError::InternalFailure(format!(
                    "OTLP export failed: {}",
                    error.without_url()
                ))
            })?;
            if response.status().is_success() {
                Ok(())
            } else {
                Err(OTelSdkError::InternalFailure(format!(
                    "OTLP collector answered {}",
                    response.status()
                )))
            }
        }
    }

    impl SpanExporter for OtlpHttpSpanExporter {
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            let result = self.post(batch);
            if let Err(error) = &result {
                tracing::debug!(target: "starlings::otel", %error, "span export failed");
            }
            result
        }

        fn set_resource(&mut self, resource: &Resource) {
            self.resource = resource.into();
        }
    }

    /// The kernel's tracer, or nothing when export is off.
    pub(crate) struct Tracepoints {
        provider: Option<SdkTracerProvider>,
        tracer: Option<SdkTracer>,
        capture_content: bool,
    }

    /// Span context of a running turn, used to parent a child agent's turn.
    #[derive(Clone)]
    pub(crate) struct TurnSpanLink(SpanContext);

    impl Tracepoints {
        pub(crate) fn disabled() -> Self {
            Self {
                provider: None,
                tracer: None,
                capture_content: false,
            }
        }

        /// Build the exporter pipeline from configuration and `OTEL_*`
        /// environment variables. Never fails: a bad setting disables export.
        pub(crate) fn from_config(config: &OtelConfig) -> Self {
            match resolve_otel_config(config, |name| std::env::var(name).ok()) {
                Some(resolved) => Self::from_resolved(&resolved),
                None => Self::disabled(),
            }
        }

        /// Build the batch-export pipeline for resolved settings.
        pub(crate) fn from_resolved(resolved: &ResolvedOtelConfig) -> Self {
            let processor = BatchSpanProcessor::builder(OtlpHttpSpanExporter::new(resolved))
                .with_batch_config(
                    BatchConfigBuilder::default()
                        .with_max_queue_size(resolved.max_queue_size)
                        .build(),
                )
                .build();
            let provider = SdkTracerProvider::builder()
                .with_span_processor(processor)
                .with_resource(
                    Resource::builder_empty()
                        .with_service_name(resolved.service_name.clone())
                        .build(),
                )
                .build();
            tracing::info!(
                target: "starlings::otel",
                endpoint = %resolved.traces_url,
                capture_content = resolved.capture_content,
                semconv = GENAI_SEMCONV_VERSION,
                "OpenTelemetry span export enabled"
            );
            Self::with_provider(provider, resolved.capture_content)
        }

        /// Use a caller-built provider (tests install an in-memory exporter).
        pub(crate) fn with_provider(provider: SdkTracerProvider, capture_content: bool) -> Self {
            let scope = InstrumentationScope::builder(INSTRUMENTATION_SCOPE)
                .with_version(env!("CARGO_PKG_VERSION"))
                .with_schema_url(GENAI_SEMCONV_SCHEMA_URL)
                .build();
            Self {
                tracer: Some(provider.tracer_with_scope(scope)),
                provider: Some(provider),
                capture_content,
            }
        }

        pub(crate) fn begin_turn(
            &self,
            meta: TurnSpanMeta<'_>,
            parent: Option<TurnSpanLink>,
        ) -> Option<TurnSpans> {
            let tracer = self.tracer.clone()?;
            let parent_cx = match parent {
                Some(TurnSpanLink(context)) => Context::new().with_remote_span_context(context),
                None => Context::new(),
            };
            let mut attributes = vec![
                KeyValue::new(attr::GEN_AI_OPERATION_NAME, attr::OP_INVOKE_AGENT),
                KeyValue::new(attr::GEN_AI_AGENT_ID, meta.agent_id.to_string()),
                KeyValue::new(attr::GEN_AI_AGENT_NAME, meta.agent_name.to_string()),
                KeyValue::new(attr::GEN_AI_PROVIDER_NAME, meta.provider_id.to_string()),
                KeyValue::new(attr::GEN_AI_REQUEST_MODEL, meta.model_id.to_string()),
                KeyValue::new(
                    attr::GEN_AI_CONVERSATION_ID,
                    meta.conversation_id.to_string(),
                ),
                KeyValue::new(attr::STARLINGS_REQUEST_ID, meta.request_id.to_string()),
                KeyValue::new(attr::STARLINGS_RECEIPT_ID, meta.receipt_id.to_string()),
                KeyValue::new(
                    attr::STARLINGS_POLICY_VERSION,
                    meta.policy_version.to_string(),
                ),
            ];
            if let Some(parent) = meta.parent_agent_id {
                attributes.push(KeyValue::new(
                    attr::STARLINGS_PARENT_AGENT_ID,
                    parent.to_string(),
                ));
            }
            if let Some(parent) = meta.parent_receipt_id {
                attributes.push(KeyValue::new(
                    attr::STARLINGS_PARENT_RECEIPT_ID,
                    parent.to_string(),
                ));
            }
            if self.capture_content {
                attributes.push(KeyValue::new(
                    attr::GEN_AI_INPUT_MESSAGES,
                    meta.user_message.to_string(),
                ));
            }
            let root = tracer
                .span_builder(format!("{} {}", attr::OP_INVOKE_AGENT, meta.agent_name))
                .with_kind(SpanKind::Internal)
                .with_attributes(attributes)
                .start_with_context(&tracer, &parent_cx);
            let link = TurnSpanLink(root.span_context().clone());
            Some(TurnSpans {
                tracer,
                root: Context::new().with_span(root),
                link,
                provider_id: meta.provider_id.to_string(),
                capture_content: self.capture_content,
                open: Mutex::new(OpenSpans::default()),
            })
        }

        /// Flush queued spans and stop the export thread. Blocks briefly; call
        /// it off the async runtime.
        pub(crate) fn shutdown(&self) {
            if let Some(provider) = &self.provider {
                let _ = provider.shutdown_with_timeout(Duration::from_secs(5));
            }
        }
    }

    #[derive(Default)]
    struct OpenSpans {
        chat: Option<opentelemetry_sdk::trace::Span>,
        tool: Option<opentelemetry_sdk::trace::Span>,
    }

    /// The live span tree of one turn.
    pub(crate) struct TurnSpans {
        tracer: SdkTracer,
        root: Context,
        link: TurnSpanLink,
        provider_id: String,
        capture_content: bool,
        open: Mutex<OpenSpans>,
    }

    impl TurnSpans {
        fn open(&self) -> std::sync::MutexGuard<'_, OpenSpans> {
            self.open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        pub(crate) fn link(&self) -> TurnSpanLink {
            self.link.clone()
        }

        pub(crate) fn chat_started(&self, model_id: &str) {
            let span = self
                .tracer
                .span_builder(format!("{} {model_id}", attr::OP_CHAT))
                .with_kind(SpanKind::Client)
                .with_attributes([
                    KeyValue::new(attr::GEN_AI_OPERATION_NAME, attr::OP_CHAT),
                    KeyValue::new(attr::GEN_AI_PROVIDER_NAME, self.provider_id.clone()),
                    KeyValue::new(attr::GEN_AI_REQUEST_MODEL, model_id.to_string()),
                ])
                .start_with_context(&self.tracer, &self.root);
            self.open().chat = Some(span);
        }

        pub(crate) fn chat_finished(&self, call: &ProviderCallObservation<'_>) {
            let Some(mut span) = self.open().chat.take() else {
                return;
            };
            span.set_attribute(KeyValue::new(
                attr::GEN_AI_PROVIDER_NAME,
                call.provider_id.to_string(),
            ));
            match call.error {
                Some(error) => {
                    span.set_attribute(KeyValue::new(attr::ERROR_TYPE, "provider_error"));
                    span.set_status(Status::error(error.to_string()));
                }
                None => {
                    span.set_attributes([
                        KeyValue::new(attr::GEN_AI_RESPONSE_MODEL, call.model_id.to_string()),
                        KeyValue::new(
                            attr::GEN_AI_USAGE_INPUT_TOKENS,
                            i64::from(call.input_tokens),
                        ),
                        KeyValue::new(
                            attr::GEN_AI_USAGE_OUTPUT_TOKENS,
                            i64::from(call.output_tokens),
                        ),
                    ]);
                    if let Some(tier) = call.tool_tier.and_then(tier_name) {
                        span.set_attribute(KeyValue::new(attr::STARLINGS_TOOL_CALL_TIER, tier));
                    }
                    if self.capture_content {
                        span.set_attribute(KeyValue::new(
                            attr::GEN_AI_OUTPUT_MESSAGES,
                            call.content.to_string(),
                        ));
                    }
                }
            }
            span.end();
        }

        pub(crate) fn tool_started(&self, name: &str, arguments: &str) {
            let mut attributes = vec![
                KeyValue::new(attr::GEN_AI_OPERATION_NAME, attr::OP_EXECUTE_TOOL),
                KeyValue::new(attr::GEN_AI_TOOL_NAME, name.to_string()),
            ];
            if self.capture_content {
                attributes.push(KeyValue::new(
                    attr::GEN_AI_TOOL_CALL_ARGUMENTS,
                    arguments.to_string(),
                ));
            }
            let span = self
                .tracer
                .span_builder(format!("{} {name}", attr::OP_EXECUTE_TOOL))
                .with_kind(SpanKind::Internal)
                .with_attributes(attributes)
                .start_with_context(&self.tracer, &self.root);
            self.open().tool = Some(span);
        }

        pub(crate) fn tool_finished(&self, data: ToolSpanData<'_>) {
            let Some(mut span) = self.open().tool.take() else {
                return;
            };
            span.set_attributes([
                KeyValue::new(attr::GEN_AI_TOOL_CALL_ID, data.call_id.to_string()),
                KeyValue::new(attr::STARLINGS_GATE_DECISION, data.decision.to_string()),
                KeyValue::new(
                    attr::STARLINGS_TOOL_REQUIRED_CAPABILITIES,
                    data.required_capabilities.join(","),
                ),
            ]);
            if let Some(approval) = data.approval_used {
                span.set_attribute(KeyValue::new(
                    attr::STARLINGS_TOOL_APPROVAL_USED,
                    approval.to_string(),
                ));
            }
            if let Some(class) = data.browser_action_class {
                span.set_attribute(KeyValue::new(
                    attr::STARLINGS_BROWSER_ACTION_CLASS,
                    class.to_string(),
                ));
            }
            if let Some(reason) = data.reason {
                span.set_attribute(KeyValue::new(
                    attr::STARLINGS_GATE_REASON,
                    reason.to_string(),
                ));
            }
            if data.decision != "allowed" {
                span.set_attribute(KeyValue::new(attr::ERROR_TYPE, data.decision.to_string()));
                span.set_status(Status::error(
                    data.reason.unwrap_or(data.decision).to_string(),
                ));
            }
            if self.capture_content {
                span.set_attribute(KeyValue::new(
                    attr::GEN_AI_TOOL_CALL_RESULT,
                    data.result_preview.to_string(),
                ));
            }
            span.end();
        }

        pub(crate) fn finish(&self, receipt: &RunReceipt, stored: bool) {
            {
                // A turn that failed or was dropped mid-call leaves these open.
                let mut open = self.open();
                for mut span in [open.chat.take(), open.tool.take()].into_iter().flatten() {
                    span.set_status(Status::error("turn ended before the call returned"));
                    span.end();
                }
            }
            let span = self.root.span();
            let as_i64 = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
            span.set_attributes([
                KeyValue::new(attr::GEN_AI_PROVIDER_NAME, receipt.provider_id.clone()),
                KeyValue::new(attr::GEN_AI_RESPONSE_MODEL, receipt.model_id.clone()),
                KeyValue::new(
                    attr::GEN_AI_USAGE_INPUT_TOKENS,
                    as_i64(receipt.usage.input_tokens),
                ),
                KeyValue::new(
                    attr::GEN_AI_USAGE_OUTPUT_TOKENS,
                    as_i64(receipt.usage.output_tokens),
                ),
                KeyValue::new(
                    attr::STARLINGS_BUDGET_STEPS,
                    as_i64(receipt.usage.llm_requests),
                ),
                KeyValue::new(
                    attr::STARLINGS_BUDGET_TOOL_CALLS,
                    as_i64(receipt.usage.tool_calls),
                ),
                KeyValue::new(
                    attr::STARLINGS_BUDGET_TOKENS,
                    as_i64(receipt.usage.total_tokens),
                ),
                KeyValue::new(
                    attr::STARLINGS_BUDGET_COST_MICRO_USD,
                    as_i64(receipt.usage.estimated_cost_micro_usd),
                ),
                KeyValue::new(
                    attr::STARLINGS_MALFORMED_TOOL_CALLS,
                    as_i64(receipt.usage.malformed_tool_calls),
                ),
                KeyValue::new(attr::STARLINGS_STOP_REASON, receipt.stop.reason.clone()),
                KeyValue::new(attr::STARLINGS_RECEIPT_STORED, stored),
            ]);
            if let Some(tier) = &receipt.tool_call_tier {
                span.set_attribute(KeyValue::new(attr::STARLINGS_TOOL_CALL_TIER, tier.clone()));
            }
            if self.capture_content {
                if let Some(output) = receipt
                    .content
                    .as_ref()
                    .and_then(|content| content.output_preview.clone())
                {
                    span.set_attribute(KeyValue::new(attr::GEN_AI_OUTPUT_MESSAGES, output));
                }
            }
            if matches!(receipt.stop.reason.as_str(), "error" | "cancelled") {
                span.set_attribute(KeyValue::new(attr::ERROR_TYPE, receipt.stop.reason.clone()));
                span.set_status(Status::error(
                    receipt
                        .stop
                        .detail
                        .clone()
                        .unwrap_or_else(|| receipt.stop.reason.clone()),
                ));
            }
            span.end();
        }
    }

    fn tier_name(tier: crate::connector::ToolCallTier) -> Option<String> {
        serde_json::to_value(tier)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
    }
}

#[cfg(all(test, feature = "otel"))]
#[path = "tracepoints_tests.rs"]
mod span_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn export_is_off_by_default() {
        assert_eq!(
            resolve_otel_config(&OtelConfig::default(), env_of(&[])),
            None
        );
        // Enabled without any endpoint stays off rather than guessing one.
        let enabled = OtelConfig {
            enabled: true,
            ..OtelConfig::default()
        };
        assert_eq!(resolve_otel_config(&enabled, env_of(&[])), None);
    }

    #[test]
    fn standard_environment_variables_enable_and_override() {
        let file = OtelConfig {
            enabled: true,
            endpoint: Some("http://file:4318/".into()),
            headers: [("x-file".to_string(), "1".to_string())].into(),
            service_name: Some("from-file".into()),
            ..OtelConfig::default()
        };
        let resolved = resolve_otel_config(&file, env_of(&[])).unwrap();
        assert_eq!(resolved.traces_url, "http://file:4318/v1/traces");
        assert_eq!(resolved.service_name, "from-file");
        assert!(!resolved.capture_content);

        let resolved = resolve_otel_config(
            &OtelConfig::default(),
            env_of(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318"),
                (
                    "OTEL_EXPORTER_OTLP_HEADERS",
                    "authorization=Bearer t, x-a=b",
                ),
                ("OTEL_SERVICE_NAME", "edge"),
            ]),
        )
        .unwrap();
        assert_eq!(resolved.traces_url, "http://collector:4318/v1/traces");
        assert_eq!(resolved.service_name, "edge");
        assert_eq!(
            resolved.headers,
            vec![
                ("authorization".to_string(), "Bearer t".to_string()),
                ("x-a".to_string(), "b".to_string())
            ]
        );
    }
}
