# Provider and memory qualification

This document is the evidence contract for
[issue #120](https://github.com/surya-koritala/starlings/issues/120). It
distinguishes code, deterministic fixtures, and live service evidence:

- **Fixture** means a checked-in test against a local HTTP mock.
- **Implemented** means the public runtime path carries the behavior.
- **Live passed** means a protected workflow artifact exercised a real service.
- **Not run** is not a pass.

The current capability-registry maturity remains **Public-API E2E**. The
engineering path is substantially qualified, but this commit has not produced
the protected live-service and provisioned-model artifacts required for
production promotion.

## Provider matrix

`Cancel` means the runtime stops awaiting and drops the hosted request future.
It does not claim that every vendor can prove server-side compute termination.
`Tools` describes native provider request/response fields; the governed
plaintext tool shim is separate.

| Provider | Text fixture | Native stream | Tools / parallel | Usage parsed | Cancel / timeout | Vision / audio | Model/API selection | Live evidence for this commit |
|---|---:|---:|---:|---:|---:|---:|---|---|
| Azure OpenAI | Yes | Yes, SSE | Yes / yes | Input, output, cached | Yes / yes | Not in the standard message contract | Deployment + configured API version | **Not run** |
| OpenAI | Yes | Yes, SSE | Yes / yes | Input, output, cached | Yes / yes | Not in the standard message contract | Configured model; OpenAI v1 family | **Not run** |
| Anthropic | Yes | Yes, SSE | Yes / yes | Input, output, cache-read | Yes / yes | Not in the standard message contract | Configured model; Messages API family | **Not run** |
| Groq | Yes | Yes, SSE | Yes / yes | Prompt, completion, cached when present | Yes / yes | Unsupported | Configured model; OpenAI-compatible v1 | **Not run** |
| DeepSeek | Yes | Yes, SSE | Yes / yes | Prompt, completion, cache-hit when present | Yes / yes | Unsupported | Configured model; OpenAI-compatible v1 | **Not run** |
| Gemini | Yes | Yes, SSE | Yes / yes | Prompt, candidate + thought, cached | Yes / yes | Not in the standard message contract | Configured model; GenerateContent v1beta family | **Not run** |
| Hugging Face text generation (default) | Yes | No; bounded non-streaming fallback | No / no; explicit governed shim or reject | Estimated input/output bytes; not provider-reported | Yes / yes | Unsupported | Configured legacy model endpoint | **Not run** |
| Hugging Face chat router (opt-in) | Yes | Yes, SSE | Yes / yes; selected model/provider must support functions | Prompt, completion, cached when supplied | Yes / yes | Unsupported | Configured router endpoint and model:provider | **Not run** |
| vLLM | Yes | Yes, SSE | Yes / yes | Prompt, completion, cached when present | Yes / yes | Unsupported | Configured model; OpenAI-compatible v1 | **Not run** |
| Ollama | Yes | Yes, NDJSON | Yes / yes | Prompt/eval counts when present | Yes / yes | Vision flag from `/api/show`; no image content in the message contract | Configured endpoint and model; `/api/tags` + `/api/show` discovery | **Not run** |
| OpenAI-compatible (generic), and the `glyd`, `openrouter`, `llamacpp` presets | Yes | Yes, SSE | Yes / yes, or a fallback tier per model | Prompt, completion, cached when present | Yes / yes | Vision flag where the listing reports it; no image content in the message contract | Configured endpoint and model; `GET {base}/models` discovery | **Not run** |
| Candle/GGUF | Controlled decoder/drain fixtures; gated real-model test | Yes, token decode | No / no | Generated-token count; no input usage | Cooperative decode cancellation / wall timeout | Unsupported | CPU, quantized Llama-family GGUF; Simple, ChatML, or Llama 3 template | **Not run** |

No adapter advertises audio. The OpenAI-compatible adapter (and its presets),
vLLM and Ollama implement model discovery and report per-model capabilities,
including a `vision` flag where the server's listing says the model reads
images; `StandardMessage` still carries text only, so the flag is information,
not a working image path. Every other field defaults to false, so callers
cannot infer support from a provider name. See
[Capability-aware model routing](#capability-aware-model-routing).

A green nightly run with an empty provider set retains a dated `not_run` plan
and skips live contracts. It verifies fixture contracts only; it is not live
provider evidence and never permits a production claim. Invalid provider sets
fail, and every explicitly selected live provider must still report `passed`.

## Capability-aware model routing

Starlings is provider-neutral. Every provider below is reached over HTTP
through the same adapter trait, and nothing in the kernel depends on any one
of them. **No preset in this section has been exercised against a live server
in this change**: everything described here is verified with local HTTP mocks
(wiremock) built from each server's documented payloads. Treat field names and
defaults as "implemented to the documentation", not "observed in production".

### Providers and presets

`llm_provider = "openai-compatible"` talks to any server that implements the
OpenAI chat-completions API. The presets are the same adapter with a default
address and starting capabilities filled in; they link no vendor code.

| `llm_provider` | Default address | API key | Starts with | Notes |
|---|---|---|---|---|
| `openai-compatible` | none: set `base_url` (or `OPENAI_COMPATIBLE_BASE_URL`) | optional: `api_keys."openai-compatible"`, the variable named by `api_key_env`, or `OPENAI_COMPATIBLE_API_KEY` | native tools, streaming | Loopback addresses are treated as local for failover routing, anything else as cloud |
| `glyd` | `http://127.0.0.1:8000/v1` (`GLYD_BASE_URL`) | optional: `GLYD_API_KEY` | native tools, JSON-schema output, forced tool choice, reasoning content | Local `glyd serve`. If nothing is listening, the error says so and how to start it |
| `openrouter` | `https://openrouter.ai/api/v1` (`OPENROUTER_BASE_URL`) | required: `OPENROUTER_API_KEY` | native tools; per-model values from its listing | Cloud |
| `llamacpp` | `http://127.0.0.1:8080/v1` (`LLAMACPP_BASE_URL`) | optional: `LLAMACPP_API_KEY` | native tools, JSON-schema output | Also reads `/props` for the context the server was started with |
| `vllm` | `http://localhost:8000/v1` (`VLLM_BASE_URL`) | optional: `VLLM_API_KEY` | native tools, JSON-schema output | Unchanged adapter; now also discovers models and honours `base_url` |
| `local` | `http://localhost:11434` (`api_keys.local`) | none | native tools, JSON-schema output | Ollama. A configured `context_window` is sent as `num_ctx` |

`[provider] base_url` takes precedence over the environment variable, which
takes precedence over the default. The other providers (`azure-openai`,
`openai`, `anthropic`, `groq`, `deepseek`, `gemini`, `huggingface`,
`on-device`) are configured as before.

```toml
llm_provider = "glyd"
default_model = "Qwen/Qwen3.5-9B:linnet"

[provider]
# base_url = "http://127.0.0.1:8001/v1"   # if the server reported another port
# api_key_env = "MY_GATEWAY_KEY"           # name of the variable, never the key
tool_mode = "auto"                         # auto | native | json-schema | prompt
max_offered_tools = 25                     # 0 = no limit
context_bytes_per_token = 3                # 1..8; see "The context window is used"
# core_tools = ["read_file", "write_file", "edit_file", "run_command"]

[provider.capabilities]                    # every key optional; these always win
# context_window = 8192
# max_output_tokens = 2048
# tool_calls = false
# json_schema_output = true
# forced_tool_choice = false
# vision = false
# reasoning_content = true
# prompt_caching = true                   # send explicit cache breakpoints
# reasoning_effort = "reasoning"          # none | reasoning_effort | reasoning | native
```

When the `glyd` preset cannot connect, the error is, for example:

```text
the local Glyd server is not running at http://127.0.0.1:8000/v1. Start it with
`glyd serve <MODEL>` (for example `glyd serve Qwen/Qwen3.5-9B:linnet`). It listens
on 127.0.0.1:8000, or the next free port up to 8020 when 8000 is busy; if it
reports another port, set `base_url` under `[provider]`
```

The address and command come from Glyd's own API notes. The message is only
used when the connection is refused; an HTTP error from a running server is
reported as that error.

### How capabilities are discovered and overridden

Capabilities are tracked per model (`ModelInfo { id, context_window,
capabilities, source }`), not only per adapter. The effective value of each
field is the first of:

1. **Configured**: a key under `[provider.capabilities]`. The kernel applies
   these to every adapter, including ones with no discovery.
2. **Discovered**: what the provider's model listing reports.
3. **Default**: what the adapter assumes for its API family.

`source` records which layer supplied the model's values (`configured`,
`discovered` or `default`). Discovery runs when an agent's session is opened
(an OpenAI-compatible adapter keeps the first successful listing for later
sessions; `starlings models` always asks again), is bounded to five seconds,
and is never fatal: a missing, failing, slow or
malformed listing falls back to configured and default values and is logged.

| Endpoint | Request | Context window read from | Other fields read |
|---|---|---|---|
| vLLM | `GET {base}/models` | `max_model_len` | |
| Glyd | `GET {base}/models` | `max_model_len` | |
| llama.cpp | `GET {base}/models`, then `GET /props` | `/props` `default_generation_settings.n_ctx` (the running context); else `meta.n_ctx_train` (the training window) | |
| OpenRouter | `GET {base}/models` | `context_length`, else `top_provider.context_length` | `top_provider.max_completion_tokens`; `supported_parameters` (`tools`, `structured_outputs`, `reasoning`, `reasoning_effort`); `architecture.input_modalities` (`image`); `pricing.input_cache_write` above zero (explicit prompt caching) |
| Other gateways | `GET {base}/models` | `context_window`, `max_context_length`, `n_ctx` | `max_output_tokens`, `max_completion_tokens`, `capabilities` |
| Ollama | `GET /api/tags`, then `POST /api/show` per model (first 32, plus the configured one) | the Modelfile's `num_ctx` parameter; else `model_info."<arch>.context_length"` | `capabilities` (`tools`, `vision`, `thinking`) |

The listing may be an OpenAI envelope (`{"data": [...]}`), `{"models": [...]}`
or a bare array; numbers may be JSON numbers or decimal strings. A model the
server does not list (an alias, or a path) is still described, from configured
and default values.

Ollama caveat: when no `num_ctx` is set in the Modelfile, the discovered value
is the most the model can take, while the runner loads it with its own smaller
default. Set `context_window` under `[provider.capabilities]` to make both
sides agree: Starlings then sends that value as `num_ctx` on every request and
budgets against it.

`starlings models` prints what the configured provider reports, without
booting a kernel:

```text
$ starlings models
Provider: Glyd (glyd)
Model:    Qwen/Qwen3.5-9B:linnet
Tools:    native tier

  MODEL                     CONTEXT   OUTPUT  TOOLS  SCHEMA  VISION  REASONING  SOURCE
* Qwen/Qwen3.5-9B:linnet       4096        -  yes    yes     no      yes        discovered
```

`--json` prints the same listing as JSON, and `--config <file>` reads another
configuration file. If discovery fails the command still succeeds, shows the
configured model with configured and default values, and says why discovery
failed. (The sample above is the format produced against a mock listing.)

### The context window is used

When the model's context window is known and the agent's context budget
(`budgets.max_context_tokens`, default 65536; unbounded in the interactive
`starlings` CLI) does not fit in it, the budget is clamped. The executor's
existing paging (`compact_to_token_budget`) then evicts old turns itself,
instead of the server silently truncating the prompt or refusing it. The clamp
is logged as a warning and recorded in the agent's activity log as
`context_budget_clamped` with the model, window, configured budget, resulting
budget, conversion ratio and source. An unknown window changes nothing.

The clamped budget is computed in two steps:

1. Prompt tokens = window minus the completion allowance
   (`budgets.max_output_tokens_per_request`, default 4096, at most half the
   window).
2. Budget = prompt tokens x `context_bytes_per_token` (default 3).

The second step exists because the executor does not tokenize. It measures a
prompt by its serialized bytes and counts every byte as one token, which is a
safe upper bound but roughly three to four times the real count for English,
code and JSON. `context_bytes_per_token` is the assumed average used to
express a window given in tokens in that unit:

| `context_bytes_per_token` | Effect |
|---|---|
| `1` | The prompt can never overrun the window, but only about a quarter of it is used |
| `3` (default) | Ordinary text fits; unusually dense text (long runs of digits or hex, base64, some non-Latin scripts) can exceed the window and is then truncated or refused by the server, as it was before clamping existed |
| up to `8` | For tokenizers known to average more bytes per token |

The ratio is an assumption, not a measurement, and has not been calibrated
against any live model in this change.

If the offered tool definitions alone do not fit the clamped budget, the turn
fails before any provider request with a `context pressure` error rather than
sending a prompt the model cannot hold. The default tool set matters here: the
25 definitions offered by default serialize to about 9.6 kB, and the ten
default `core_tools` to about 4 kB. With the default ratio and completion
allowance that needs a window of roughly 8k tokens for the full offer and 4k
for the core set, before any conversation. For a small local model, lower
`max_offered_tools`, lower `budgets.max_output_tokens_per_request`, raise the
server's context, or use a narrower permission profile.

### Three tool-calling tiers

| Tier | Used when (`tool_mode = "auto"`) | What is sent | How calls come back |
|---|---|---|---|
| `native` | the model reports `tool_calls` | native tool definitions | structured `tool_calls` |
| `json-schema` | no native tools, but `json_schema_output` | no native definitions; a system message listing the tools; `response_format: {"type": "json_schema", ...}` (Ollama: `format`) holding the reply to one flat envelope (see below) | `{"action": "final", ..., "final": "..."}` becomes the answer; `{"action": "tool", "tool": "...", "arguments": {...}}` becomes one ordinary tool call |
| `prompt` | neither | no native definitions; a system message describing the plaintext call form | fenced or bare JSON recovered from the reply text |

`tool_mode` forces a tier (`native`, `json-schema`, `prompt`). Whatever the
tier, every call goes through the same syscall gate; a tier changes how a call
is written, never what an agent may do. In the `json-schema` tier each reply
carries at most one call, and earlier calls and results are replayed to the model as plain text
because such a model has no tool roles in its chat template. Replies in
this tier are not streamed token by token: the decoded answer is published
once. If a server ignores the schema and returns ordinary text, the text is
treated as the answer and plaintext recovery still applies.

The `json-schema` envelope is one object with four required fields and
`additionalProperties: false`, and no top-level `anyOf`, so strict schema
validators accept it and no tool's optional parameters count against their
limits:

```json
{"action": "tool" | "final", "tool": "<one of the offered names>" | null,
 "arguments": {...} | null, "final": "<answer>" | null}
```

Nullable fields are written as `anyOf: [<type>, {"type": "null"}]`. After
decoding, the arguments are checked against the chosen tool's parameter
schema (required properties, unknown properties when the tool forbids them,
property types and enums); a call that does not fit is not run and the model
is told what was wrong through the malformed-call recovery. Some endpoints
silently close every open object in a reply schema, so the model can only
send `"arguments": {}`. When a reply calls a tool that has required
parameters with empty arguments, the router asks once more in the strict
dialect, where `arguments` is a string holding the JSON object, and keeps
that dialect for the provider and model. Observed in the live re-run
(`docs/LIVE_ACCEPTANCE.md`): the Anthropic-family upstreams on OpenRouter
need the strict dialect; the qwen upstreams fill the open object and leave
the string empty.

`provider_routing.<id>.tool_incompatible_primary = "reject"` still refuses a
primary without native tools before any request. Failover backups must
implement native tools; fallback tiers apply to the primary only.

Turn usage counts the tier that served each provider call:
`native_tool_requests`, `json_schema_tool_requests`, `prompt_tool_requests`
(zero fields are omitted). The fallback tiers also count in
`degraded_requests`, and the `provider_tool_degradation` audit record names
the tier.

### Reasoning content

Reasoning is never shown to the user and never a source of tool calls:

- A separate `reasoning_content` field (whole or streamed) is not read.
- Leading `<think>…</think>` blocks in the reply text are removed, as is text
  up to a lone `</think>` when the chat template opened the block in the
  prompt. A block that is never closed leaves no visible answer.
- Plaintext tool calls are recovered only from the text after the reasoning.
  A call written only inside it is not executed.
- Streamed deltas pass through the same filter, so a leading block is not
  published. The lone-`</think>` form cannot be recognised until the marker
  arrives, so in that case the reasoning has already been streamed and only
  the final response is cleaned.

Replies that carry provider replay metadata (Anthropic, Gemini) are left
untouched; those adapters handle their own signed thinking.

### Prompt caching and reasoning effort

Both are capabilities of the serving model, not of a vendor. The connector
resolves every request against the model that serves it (after failover,
with `[provider.capabilities]` applied) and drops what the model does not
support, with a debug log; adapters only choose the wire form.

| Capability | Values | Default by adapter | OpenRouter discovery |
|---|---|---|---|
| `prompt_caching` | `true` / `false` | Anthropic `true`; others `false` | `pricing.input_cache_write` above zero |
| `reasoning_effort` | `none`, `reasoning_effort` (top-level string), `reasoning` (`{"effort": ...}` object), `native` | Anthropic `native` (`output_config.effort`); others `none` | `supported_parameters` has `reasoning` (object form, preferred) or `reasoning_effort` |

**Prompt caching.** The prompt is ordered so its prefix is stable: tool
definitions in name order (the registry's own order differs from process to
process, which defeated caching across runs), then the system prompt with the
project instructions, then the conversation. When the model reports explicit
caching and `[provider] prompt_caching` is on (the default), breakpoints are
sent: the Anthropic Messages adapter marks the last tool, the first system
block and the last block of the latest user message with
`cache_control: {"type": "ephemeral"}`; the OpenAI-compatible adapter marks
the first system message and the latest user message as text parts with
`cache_control`, the form OpenRouter passes to models with explicit caching.
Models that cache automatically need no breakpoints and are not sent any;
their cache reads are still counted.

Cache reads are `LlmUsage.cached_tokens` and cache writes
`LlmUsage.cache_write_tokens`, both part of the input tokens. They are read
from `prompt_tokens_details.cached_tokens` and
`prompt_tokens_details.cache_write_tokens` (or `cache_creation_input_tokens`)
on chat completions, and from `cache_read_input_tokens` and
`cache_creation_input_tokens` on Anthropic Messages, where `input_tokens`
excludes both and the total is their sum. Run receipts carry both
(`usage.cached_tokens`, `usage.cache_write_tokens`); Prometheus exports
`starlings_prompt_input_tokens_total`,
`starlings_prompt_cache_read_tokens_total`,
`starlings_prompt_cache_write_tokens_total` and the hit ratio
`starlings_prompt_cache_hit_ratio`; `/usage` in the terminal client prints
the totals, and `RUST_LOG=starlings::usage=debug` logs them per turn. The
`usage_log` table keeps cache reads only; writes are not persisted there.

**Reasoning effort.** `low`, `medium` or `high`; unset means the provider's
default. Set it for every agent with `[provider] reasoning_effort = "low"`,
per run with `starlings --reasoning-effort high`, or per agent with
`AgentKernelImpl::set_agent_reasoning_effort` (sub-agents inherit their
parent's). It is sent only to a model that reports a setting.

```toml
[provider]
prompt_caching = true        # default; false sends no breakpoints
reasoning_effort = "medium"  # low | medium | high; omit for the provider default
```

### Response differences the shared parser accepts

OpenAI-shaped adapters share one parser. It accepts `function.arguments` as a
JSON object as well as a string, synthesises an identifier for a tool call
that has none (or an empty one), accepts a missing `type`, accepts `content`
as a list of text parts, and reports `finish_reason` as `tool_calls` whenever
calls are present, even if the server said `stop`. Arguments that are neither
a string nor an object are flagged on the call and reported back to the model
by the executor. A call with no arguments field at all is still a protocol
error. The Ollama adapter follows the same rules.

### Soft limit on offered tools

When an agent has more tools than `max_offered_tools` (default 25 through the
CLI, server and desktop app), the tools named in `core_tools` are kept, remaining slots are
filled in registry order, and the rest are listed by name only in a short
system note. The model can still request a listed tool with the plaintext call
form; the call is recovered and authorised like any other. Context budgeting
counts only the offered definitions. Loading a hidden tool's schema on demand
is not implemented.

## Native streaming conformance

Azure/OpenAI/Groq/DeepSeek/vLLM and Hugging Face chat mode use one bounded byte-safe SSE reader with
ordered native call assembly, usage, cancellation/backpressure and partial-output
retry suppression. Keyless conformance covers nine providers and both Hugging Face modes and remains distinct from live
provider qualification. See issue #351 and the hosted streaming fixtures.

## Shared runtime contract

### Errors and diagnostics

Provider HTTP failures map to typed authentication, authorization, rate-limit,
service-unavailable, invalid-request, content-filter, and timeout errors.
Rate-limit errors preserve a bounded `Retry-After`; common request-ID headers
are retained up to 256 bytes. Diagnostic bodies are read through an 8 KiB
ceiling, structured credential/prompt fields are redacted recursively, and
unstructured bodies fail closed to a generic message. Tests cover retry
classification, content-filter handling, oversized usage counters, and secret
redaction.

### Native streaming conformance

Azure OpenAI, OpenAI, Groq, DeepSeek, vLLM and Hugging Face chat mode use one SSE reader. Anthropic Messages and Gemini streamGenerateContent share its byte framing, wire ceilings, cancellation and bounded event sink through their typed decoders. It retains
UTF-8 across HTTP chunks, accepts SSE line endings and comments, reassembles
parallel function arguments by index, and preserves final prompt, completion
and cached usage (including DeepSeek cache-hit fields). The entire response,
including comments and incomplete events, is capped at 8 MiB. Tool-call count
and identities are bounded; malformed arguments, sparse indexes and duplicate
identities fail before any tool execution. A truncated stream is an error.

The reusable fixture checks all nine network adapters and both Hugging Face modes
independently of their capability flags: nine native modes publish multiple text
deltas; completion-only modes publish one completed delta. Concatenated text must equal the terminal
response. A paused chunked HTTP fixture proves delivery before completion and
split UTF-8 handling. Cancellation and deadlines cover channel backpressure;
visible-output failures suppress connector retry and failover. These tests run
in `provider-streaming.yml` and the platform/workspace CI suites without keys,
model downloads or live requests. They qualify the protocol implementation;
real provider evidence remains **Not run**.

### Anthropic and Gemini typed streams

Anthropic accumulates text, JSON tool fragments, cumulative output usage and
signed thinking blocks. Native calls become available only after the message
stops and all blocks close; fragments never execute. Its history compiler pairs
parallel tool results and replays complete signed blocks through later turns.

Gemini uses `streamGenerateContent?alt=sse` with `x-goog-api-key` in the header.
It preserves every streamed Content entry and exact part ordering, including a
late signature on empty text. Thought text is retained privately rather than
published as a text delta. The opaque replay payload retains chunk-part counts
and is capped at 256 KiB, 2048 chunks and 4096 parts; each chunk is at most 64
parts and terminal native calls are limited to 64. Schema/min-reader 12 prevents
older adapters from flattening even short signed histories. Usage includes
thought tokens; a blocking final finish reason returns a typed filter error.

Both protocols share the 8 MiB wire ceiling and enforce a 1 MiB event ceiling.
Clean EOF after complete text events can return that text with no finish reason.
EOF within a wire event, unfinished tool calls, transport failures, malformed
JSON and oversized replay state fail. Visible failures retain retry/failover
suppression; cancellation and deadlines cover event-sink backpressure.

These rules follow the [Anthropic streaming contract](https://platform.claude.com/docs/en/build-with-claude/streaming)
and [Gemini GenerateContent signature contract](https://ai.google.dev/gemini-api/docs/generate-content/thought-signatures).
The [official SDK history accumulator](https://github.com/googleapis/python-genai/blob/main/google/genai/chats.py)
retains streamed model Content entries separately. Keyless CI fixtures qualify
this implementation; protected real-service qualification remains **Not run**.

### Retry, circuit breaking, and failover

The production executor owns bounded transient retry rounds and backoff. Inside
one round, the resilient connector owns at most one fresh attempt per compatible
provider in the ordered failover chain. This avoids stacked retry loops while
still producing actual provider/model/attempt attribution. Each round durably
reserves its worst-case failover request/token count before provider I/O and
reconciles the exact attempts after success, failure, or cancellation. A later
retry round requires a new durable admission.

A tool-incompatible primary uses an explicit policy. The compatibility default
is `degraded-shim`: native definitions are omitted, the same declarations are
offered through a fallback tier (JSON-schema constrained output where the model
supports it, otherwise a plaintext tool protocol; see
[Three tool-calling tiers](#three-tool-calling-tiers)), and every recovered call
still passes the normal gate. The connector warns and records provider/model/dropped-definition
count once per logical session in the agent's bounded activity log. Turn usage
reports `degraded_requests`, `dropped_native_tool_definitions` and
`shim_recovered_tool_calls`; zero fields are omitted for older wire/checkpoint
compatibility. Audit retention remains the normal bounded observability policy.

An operator can require native support at boot:

```toml
[provider_routing.huggingface]
tool_incompatible_primary = "reject"
```

`reject` returns `ToolIncompatiblePrimary` before provider request or failover I/O;
it is permanent on the wire. Empty tool sets are accepted, and native primaries
produce no degradation event. Provider views expose this routing policy. The
rendered protocol's serialized bytes and native declarations are alternative
representations. Context/token admission reserves their maximum with the prompt,
so failover is covered without charging both representations. This is fixture-tested behavior;
real model quality remains not run.

Failover is compatibility-checked before any backup receives a prompt:

- a request carrying native tools never routes to an adapter without tool
  support;
- local prompts do not route to a cloud provider unless an operator explicitly
  enables it;
- a required processing region rejects adapters that do not declare that
  region;
- cancellation and content-filter decisions stop the whole chain.

Regression tests prove cancellation starts no backup request, incompatible tool
failover is skipped, local-to-cloud routing is denied by default, one half-open
circuit probe is admitted, and successful backup attribution records the
actual provider/model and exact attempt count.

Provider HTTP requests themselves remain at-least-once across a transient
network failure: a retry can repeat a request when the service processed it but
the response was lost. Tool side effects are not executed until a successful
model response reaches the governed executor. Executor retries are disabled for
sessions that explicitly declare their own retry loop.

### Usage and pricing

The executor prices the provider and concrete model that actually served the
successful response, including failover. Provider-reported input, output, and
cached usage stays distinct from conservative admission estimates. Missing
provider usage is explicitly marked as estimated; the runtime does not invent a
vendor invoice.

## Hugging Face endpoint selection

Checked **2026-10-08**: the official [chat-completion API](https://huggingface.co/docs/inference-providers/en/tasks/chat-completion)
documents router tools, token usage and SSE. The [function-calling guide](https://huggingface.co/docs/inference-providers/en/guides/function-calling)
requires a compatible provider/model pair; streaming availability also varies.
The [supported-model table](https://huggingface.co/inference/models) lists
`Qwen/Qwen3.5-9B` with tool support on DeepInfra, Together and OVHcloud. The
adapter's older default, `meta-llama/Llama-3.1-8B-Instruct`, is listed with tools
on DeepInfra and without tools on Novita/Nscale. Provider mappings alone do not
establish function support. These are upstream declarations, not a live Starlings test.

Select chat mode explicitly and pin the provider:

```toml
llm_provider = "huggingface"
default_model = "Qwen/Qwen3.5-9B:deepinfra"
huggingface_api_mode = "chat-completions"
# Optional compatible gateway override; default is https://router.huggingface.co/v1.
# huggingface_base_url = "https://gateway.example/v1"
```

Credentials retain the existing configured key or `HUGGINGFACE_API_KEY` /
`HF_API_KEY` sources. Chat mode uses shared OpenAI-shaped request/response code
and the bounded SSE reader; it preserves native call IDs and tool-result turns.
Malformed calls fail the entire response before execution. Unsupported
model/provider requests surface typed upstream errors; there is no automatic
switch to the completion endpoint or hidden tool removal.

Omitting the mode keeps `text-generation`. Direct native tool requests now
return `ToolIncompatiblePrimary` before HTTP. The normal kernel path retains
the default governed plaintext shim, a once-per-session degradation audit and
turn counters. Legacy usage contains conservative UTF-8 byte estimates with
`provider_reported = false`; it is not a tokenizer measurement or an invoice.
Chat requests without returned usage are likewise marked unreported. Both
modes have deterministic CI fixtures; live provider quality remains **not run**.

## Gemini native history

The GenerateContent adapter sends JSON-schema function declarations and parses
all native function calls in response order. Tool results are paired by call ID
and returned as functionResponse parts in original call order in one user turn
for parallel calls, even when results arrive in reverse order.
Upstream IDs are retained when present; missing IDs receive a durable unique
synthetic ID. Synthetic IDs are never inserted into signed native response parts.
System instructions use the separate systemInstruction field.

Bounded provider/model-specific assistant metadata preserves native parts and
thought signatures exactly through saved conversations, checkpoints and cloning.
Thought-marked text is excluded from visible answer content. Native text is
returned as text even when a code example resembles the plaintext tool shim. Malformed parts,
non-object arguments, duplicate IDs, changed signed content, orphan results and
incompatible provider/model history fail closed. Native history cannot fail over
to a provider or model that cannot replay it. Signed history and its following
messages stay pinned under context pressure; insufficient context rejects the
request before provider I/O. Usage includes thought tokens in output accounting.

Responses are limited to 1 MiB, native messages to 64 parts, and opaque replay
payloads to 256 KiB. Replay state is not a tool permission. Tool calls still pass
through the declaration, namespace, capability, MAC, approval and cgroup gate.
The wiremock and kernel restart tests are fixtures; live Gemini evidence remains
**not run**. Schema 11 prevents an older reader from discarding replay state.
Custom Rust adapters constructing StandardMessage or LlmResponse literals must
initialize the new optional provider_metadata field, normally to None.

The contracts follow Google's [GenerateContent API reference](https://ai.google.dev/api/generate-content)
and [thinking state documentation](https://ai.google.dev/gemini-api/docs/thinking).

### Local-provider streaming

Ollama requests native NDJSON and emits each content fragment as its record
arrives. UTF-8 survives HTTP chunk boundaries; terminal `done` supplies prompt,
output and cached usage. The complete wire is capped at 8 MiB and each record at
1 MiB. Native function calls are bounded, ordered by their indexes, validated as
JSON objects and returned only with a terminal record. Unknown or truncated
records fail; visible failures cannot restart or fail over. Thinking fields are
not displayed; this change preserves the existing text/tool history contract.

A model without a tool template retains its one retry without tool definitions
and the existing governed plaintext recovery. Both sends are admitted through
the current durable request/token budget, and actual attempts are reconciled on
success, failure or cancellation. No extra tool execution path is introduced.

Candle publishes stateful tokenizer suffixes during actual sampled-token
decode, through a bounded four-item worker bridge. It buffers incomplete UTF-8,
flushes only the pending tokenizer tail, and refuses a terminal response if its
published prefix differs from the original batch decode. Output is capped at
64 KiB; a tokenizer that revises its published prefix fails closed. Cancellation,
deadlines and dropped futures signal the worker; cancellation/deadline close
the bridge before awaiting the existing five-second cleanup bound. Model cache
state resets between independent turns, and lock acquisition is cancellable.

CI uses a controlled token source with the same detokenizer/worker bridge and
shared capability conformance. This proves incremental transport and cleanup;
it is not real GGUF inference or model-quality evidence. The protected
on-device report is now schema 2 and must prove actual multi-delta decode,
byte-identical stream/batch output for the same prompt/seed, and cancellation
after a decoded delta. Older reports cannot authorize promotion. The gated
real-model test and protected artifact remain **Not run** on this source.

## On-device boundary

The feature-gated Candle adapter is a CPU-only, in-process GGUF path. It:

- validates file metadata against a configurable 16 GiB default before parsing;
- supports a configurable 4,096-token default context ceiling and output clamp;
- requires a matching tokenizer and explicit Simple, ChatML, or Llama 3
  template;
- checks cancellation before tokenization, between 64-token prefill chunks, and
  on every decode token;
- serializes inference per loaded model and reports the configured stable model
  identifier;
- cleanly rejects missing, corrupt, and oversized models.

It does not support GPU execution, arbitrary GGUF architectures, native tools,
multimodal input, batching, or provider-style input-token usage. A real model is
therefore qualified only by the protected
`on-device-qualification.yml` workflow on a repository-owned runner. Model
weights are never fetched by pull-request CI.

The workflow accepts only an existing `vX.Y.Z` or `vX.Y.Z-rc.N` tag that points
to its exact clean checkout. Protected environment variables supply absolute,
non-symlink model and tokenizer paths plus a stable hardware ID; paths, prompts,
generated text, and weights never enter dispatch history or the artifact. The
bounded report binds the source commit and release candidate to SHA-256 model,
tokenizer, and configuration identities. It records load, bounded generation,
peak RSS, and cancellation latency against explicit targets.

Cancellation qualification is stronger than observing an API error: the
adapter signals its blocking inference worker and waits for that worker to
finish before returning cancellation or timeout. Failure to drain within the
bounded cleanup interval fails closed. The retained report still sets
`production_claim_allowed` to false. It becomes usable on-device proof only
after the exact artifact and runner provenance are independently reviewed, and
whole-product promotion still requires every other release gate. This
repository has implemented and regression-tested the gate, but has not yet
published an independently approved real-model artifact.

## Durable retrieval memory

Facts persist the embedding model ID, version, dimension, content hash, and
vector. Query validates all five fields plus finite numeric values. A stale,
legacy, malformed, wrong-dimension, or content-mismatched vector is
deterministically rebuilt and persisted before ranking.

The public wire protocol and Rust SDK support store, semantic query, update,
delete, and full-agent reindex. The context manager retains per-agent fact rows
and search indexes instead of rebuilding them for every query. Deterministic
planes are shared; vectors and buckets remain private. Mutations are agent-owned;
tests cover
cross-agent denial, 160 concurrent writes without loss, large top-k queries,
corrupt/stale rebuilds, and tenant purge that removes runtime/memory artifacts
without damaging another tenant or deleting durable agent identity history.

The default offline embedding is `blended-feature-hash` version 2 at 256
dimensions. It is deterministic and dependency-free; it is not a neural
embedding model and should not be described as equivalent to one. An
[opt-in HTTP embedding backend](HTTP_EMBEDDINGS.md) supports configured
OpenAI-compatible/Ollama services with typed failures, model/dimension repair and
same-corpus comparison. Actual neural-model quality remains not run.

### Exact-vs-ANN gate

`memory-qualification` builds the same corpus into exact cosine and deterministic
LSH indexes, runs planted queries, emits JSON evidence, and fails when:

- mean recall@10 is below `0.80`; or
- exact/ANN top-1 agreement is below `0.99`; or
- ANN query p95 is not below exact p95 at 10,000 or more items.

Run it with:

```bash
cargo run -p os-benchmark --bin memory-qualification --locked
```

The default corpus is 10,000 items and 100 queries. A local development-profile
run on 2026-07-25 produced recall@10 `1.0` and top-1 agreement `1.0`. Its ANN
p95 (`44.260 ms`) was slower than exact search (`25.052 ms`) on that host, so
this is quality evidence—not a performance SLO. The CI artifact records each
runner's build/query timing and Linux resident memory. The retained cache,
binary-embedding migration, deterministic ordering and revised performance gate
are described in [memory retrieval](MEMORY_RETRIEVAL.md). The
[2026-10-08 Linux fixture](../benchmarks/retrieval/2026-10-08-linux-10k/README.md)
passed with recall/top-one agreement 1.0 and ANN p95 15.228 ms versus exact
17.851 ms; it measures index searches and excludes database warming.
The [2026-10-08 100k context fixture](../benchmarks/retrieval/2026-10-08-linux-100k/README.md)
passes the actual API under 60 seconds of concurrent updates and queries: cold
16.035 seconds, warm p95 135.619 ms, concurrent-read p95 839.088 ms and process
peak RSS 398,667,776 bytes. Recall/top-one are 1.0 before and after mutation;
189 reads/189 writes preserve all facts and the foreign sentinel. These are
synthetic runner-specific results. Target deployment and 24-hour soak goals remain
[issue #125](https://github.com/surya-koritala/starlings/issues/125).

## Protected evidence workflows

- `live-provider-qualification.yml` runs fixtures every night and executes
  bounded live contracts only for the comma-separated provider IDs in the
  repository variable `STARLINGS_LIVE_PROVIDER_SET` (or the explicit manual
  dispatch input). Use `all` only when every backend is deliberately
  provisioned. The checked-in planner rejects unknown/duplicate IDs, cancels a
  stale approval-bound run when newer source is scheduled, and retains an
  exact-commit readiness artifact.
- An empty provider set fails with explicit `not_run` evidence before entering
  the protected environment. Once a provider is selected, its job must report
  `passed`; a missing credential, endpoint, deployment, or model is retained as
  `not_run` but fails the workflow. Consequently neither an empty setup nor an
  approved-but-incomplete setup can create a green live-evidence claim.
- Keep credentials/endpoints in the `provider-qualification` environment and
  model/API selections in that environment's variables. The dynamic matrix
  contains only selected providers, so unselected jobs never request
  environment approval and never receive a credential expression.
- `on-device-qualification.yml` binds a provisioned real GGUF model and
  tokenizer to one exact tagged release candidate, verifies bounded load,
  generation, cancellation drain, and peak RSS on a repository-owned CPU
  runner, and retains only non-sensitive digest-bound evidence for 90 days.
- Pull-request CI runs adapter fixtures, memory correctness/concurrency tests,
  the exact-vs-ANN quality gate, Clippy, and the full workspace regressions.

Production promotion requires reviewed `passed` artifacts for every provider
and on-device configuration the release claims to support. Providers without
such evidence remain experimental even when their fixtures pass.
