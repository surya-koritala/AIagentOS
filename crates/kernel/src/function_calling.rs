//! Function-calling shim for models without native structured tool-calling.
//!
//! Some models cannot emit the OpenAI-style structured `tool_calls` field; they
//! only return plaintext. This module bridges that gap two ways:
//!
//! 1. [`render_tools_prompt`] renders the available tool schemas into a textual
//!    instruction block the model can follow — telling it to emit a fenced JSON
//!    object like `{"tool":"name","arguments":{...}}` when it wants a tool.
//! 2. [`parse_tool_calls`] reads a plaintext model reply back and recovers any
//!    such JSON objects into structured [`ToolCall`]s.
//!
//! The executor uses `parse_tool_calls` as a *fallback*: only when a response
//! carries no native structured tool calls does it scan the plaintext. Models
//! with native function-calling are unaffected.

use crate::connector::{ToolCall, ToolDefinition};

/// Render the available tools into a textual instruction block.
///
/// The block explains the shim protocol — emit a fenced JSON object naming the
/// tool and its arguments — and lists every tool with its description and JSON
/// parameter schema. Returns an empty string when there are no tools so callers
/// can append it unconditionally without injecting noise.
pub fn render_tools_prompt(tools: &[ToolDefinition]) -> String {
    if tools.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    out.push_str(
        "You can call tools. When you want to use a tool, respond with a fenced JSON code block \
         containing an object of the form:\n\n\
         ```json\n\
         {\"tool\": \"<tool_name>\", \"arguments\": { ... }}\n\
         ```\n\n\
         Emit one such block per tool call. Put nothing else inside the block. When you do not \
         need a tool, reply with plain text instead.\n\n\
         Available tools:\n",
    );

    for tool in tools {
        out.push_str("\n- ");
        out.push_str(&tool.name);
        if !tool.description.is_empty() {
            out.push_str(": ");
            out.push_str(&tool.description);
        }
        out.push('\n');
        if let Ok(schema) = serde_json::to_string(&tool.parameters) {
            out.push_str("  parameters: ");
            out.push_str(&schema);
            out.push('\n');
        }
    }

    out
}

/// Recover zero or more tool calls from a plaintext model reply.
///
/// Scans the text for JSON objects shaped like `{"tool":"name","arguments":{...}}`
/// (also accepting `name`/`function` for the tool key and `args`/`parameters`/
/// `input` for the arguments key). Handles objects inside fenced ```` ```json ````
/// blocks and bare objects embedded in prose. Surrounding prose is ignored, and
/// malformed or non-tool JSON yields no call. Returns an empty vector when none
/// are found.
///
/// Each recovered call gets a synthetic, stable id (`shim_call_<n>`) since
/// plaintext replies carry no provider call id.
pub fn parse_tool_calls(text: &str) -> Vec<ToolCall> {
    let mut calls = Vec::new();
    for value in extract_json_objects(text) {
        if let Some(call) = value_to_tool_call(&value, calls.len()) {
            calls.push(call);
        }
    }
    calls
}

/// Interpret a parsed JSON object as a tool call, if it has the expected shape.
fn value_to_tool_call(value: &serde_json::Value, index: usize) -> Option<ToolCall> {
    let obj = value.as_object()?;

    // Accept the canonical "tool" key plus common synonyms.
    let name = obj
        .get("tool")
        .or_else(|| obj.get("name"))
        .or_else(|| obj.get("function"))
        .and_then(|v| v.as_str())?;
    if name.is_empty() {
        return None;
    }

    // Arguments are optional (a no-arg tool); default to an empty object.
    let arguments = obj
        .get("arguments")
        .or_else(|| obj.get("args"))
        .or_else(|| obj.get("parameters"))
        .or_else(|| obj.get("input"))
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));

    Some(ToolCall::new(format!("shim_call_{index}"), name, arguments))
}

/// Extract every top-level JSON object embedded in `text`.
///
/// Walks the string tracking brace depth (and skipping over string literals so
/// braces inside strings don't confuse the scan), slicing out each balanced
/// `{...}` span and attempting to parse it. Non-parseable spans are skipped.
/// This naturally handles fenced code blocks — the surrounding ```` ```json ````
/// markers are not braces, so they're ignored.
fn extract_json_objects(text: &str) -> Vec<serde_json::Value> {
    let mut objects = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'{' {
            if let Some(end) = match_balanced_object(bytes, i) {
                let slice = &text[i..=end];
                if let Ok(value) = serde_json::from_str::<serde_json::Value>(slice) {
                    objects.push(value);
                }
                // Continue scanning *after* this object so sibling objects
                // (e.g. multiple tool calls) are each found.
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }

    objects
}

/// Given a `{` at `start`, return the index of the matching `}`, or `None` if
/// the object never closes. String literals (with escapes) are skipped so that
/// braces inside JSON string values don't affect the depth count.
fn match_balanced_object(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut i = start;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else {
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }

    None
}

/// Opening marker of an inline reasoning block.
const THINK_OPEN: &str = "<think>";
/// Closing marker of an inline reasoning block.
const THINK_CLOSE: &str = "</think>";

/// Remove inline reasoning from model text, returning only the visible answer.
///
/// Reasoning models served without a reasoning parser put their scratch work
/// in the reply itself, as one or more leading `<think>…</think>` blocks. Some
/// chat templates open the block in the prompt, so the reply carries only the
/// closing marker; everything up to that marker is reasoning too. An opening
/// marker that is never closed (a reply cut off while thinking) leaves no
/// visible answer.
///
/// Only leading blocks are removed: a `<think>` that appears after visible
/// text is ordinary content. Tool calls are recovered from the returned text,
/// so a call that exists only inside the reasoning is never executed.
pub fn strip_thinking(text: &str) -> String {
    let mut rest = text;
    let mut stripped = false;
    loop {
        let trimmed = rest.trim_start();
        if let Some(after_open) = trimmed.strip_prefix(THINK_OPEN) {
            stripped = true;
            match after_open.find(THINK_CLOSE) {
                Some(end) => rest = &after_open[end + THINK_CLOSE.len()..],
                None => return String::new(),
            }
        } else {
            break;
        }
    }
    if !stripped {
        // A template that opened the block in the prompt: the reply starts
        // inside the reasoning and only closes it.
        if let Some(end) = rest.find(THINK_CLOSE) {
            if !rest[..end].contains(THINK_OPEN) {
                return rest[end + THINK_CLOSE.len()..].trim_start().to_string();
            }
        }
        return text.to_string();
    }
    rest.trim_start().to_string()
}

/// Incremental counterpart of [`strip_thinking`] for streamed text deltas.
///
/// Leading `<think>…</think>` blocks are withheld; everything after them is
/// passed through unchanged. Text that might still turn out to be the start of
/// an opening marker is held back until it is decided, so call
/// [`finish`](Self::finish) at the end of the stream to release it. A reply
/// that only closes a block opened by the prompt cannot be recognised until
/// the closing marker arrives, by which time its reasoning has already been
/// forwarded; only the terminal response is cleaned in that case.
#[derive(Debug, Default)]
pub struct ThinkingStreamFilter {
    state: ThinkingState,
    held: String,
    /// A reasoning block was removed, so the answer's leading whitespace is
    /// dropped too (as [`strip_thinking`] does).
    stripped: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
enum ThinkingState {
    /// Nothing visible yet: a reasoning block may still open.
    #[default]
    Leading,
    /// Inside a reasoning block: withhold until the closing marker.
    Thinking,
    /// Visible text has started: pass everything through.
    Visible,
}

impl ThinkingStreamFilter {
    /// Create a filter positioned at the start of a reply.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one delta and return the text that may be shown now.
    pub fn push(&mut self, delta: &str) -> String {
        if self.state == ThinkingState::Visible {
            return delta.to_string();
        }
        self.held.push_str(delta);
        let mut visible = String::new();
        loop {
            match self.state {
                ThinkingState::Visible => {
                    visible.push_str(&std::mem::take(&mut self.held));
                    break;
                }
                ThinkingState::Leading => {
                    let trimmed = self.held.trim_start();
                    if trimmed.is_empty() {
                        // Whitespace only: still undecided.
                        break;
                    }
                    if let Some(after) = trimmed.strip_prefix(THINK_OPEN) {
                        self.held = after.to_string();
                        self.state = ThinkingState::Thinking;
                        self.stripped = true;
                    } else if THINK_OPEN.starts_with(trimmed) {
                        // A partial opening marker: wait for more text.
                        break;
                    } else {
                        if self.stripped {
                            self.held = trimmed.to_string();
                        }
                        self.state = ThinkingState::Visible;
                    }
                }
                ThinkingState::Thinking => match self.held.find(THINK_CLOSE) {
                    Some(end) => {
                        self.held = self.held[end + THINK_CLOSE.len()..].to_string();
                        self.state = ThinkingState::Leading;
                    }
                    None => {
                        // Keep only a possible partial closing marker.
                        let keep = partial_suffix_len(&self.held, THINK_CLOSE);
                        let cut = self.held.len() - keep;
                        self.held = self.held[cut..].to_string();
                        break;
                    }
                },
            }
        }
        visible
    }

    /// Release text held back while the start of the reply was undecided.
    /// Reasoning that was never closed is discarded.
    pub fn finish(&mut self) -> String {
        let held = std::mem::take(&mut self.held);
        match self.state {
            ThinkingState::Thinking => String::new(),
            ThinkingState::Leading => {
                self.state = ThinkingState::Visible;
                if self.stripped {
                    held.trim_start().to_string()
                } else {
                    held
                }
            }
            ThinkingState::Visible => held,
        }
    }
}

/// Length of the longest suffix of `text` that is a proper prefix of `marker`.
fn partial_suffix_len(text: &str, marker: &str) -> usize {
    (1..marker.len())
        .rev()
        .find(|len| text.ends_with(&marker[..*len]))
        .unwrap_or(0)
}

/// Name given to the constrained-output schema sent to the provider.
pub const STRUCTURED_REPLY_SCHEMA_NAME: &str = "agent_reply";

/// JSON schema for a reply that is either a final answer or exactly one tool
/// call from `tools`.
///
/// Used by the constrained-output tier for models that cannot emit native
/// tool calls but can be held to a schema. The reply is one of:
///
/// - `{"final": "<answer text>"}`
/// - `{"tool": "<name>", "arguments": { ... }}`, with `arguments` held to that
///   tool's own parameter schema.
///
/// `unlisted` names tools whose schemas were not offered (see
/// [`limit_offered_tools`]); they may still be called, with unconstrained
/// object arguments.
pub fn structured_reply_schema(tools: &[ToolDefinition], unlisted: &[String]) -> serde_json::Value {
    let mut branches = vec![serde_json::json!({
        "type": "object",
        "properties": {"final": {"type": "string"}},
        "required": ["final"],
        "additionalProperties": false
    })];
    for tool in tools {
        let parameters = if tool.parameters.is_object() {
            tool.parameters.clone()
        } else {
            serde_json::json!({"type": "object"})
        };
        branches.push(serde_json::json!({
            "type": "object",
            "properties": {
                "tool": {"type": "string", "enum": [tool.name]},
                "arguments": parameters
            },
            "required": ["tool", "arguments"],
            "additionalProperties": false
        }));
    }
    if !unlisted.is_empty() {
        branches.push(serde_json::json!({
            "type": "object",
            "properties": {
                "tool": {"type": "string", "enum": unlisted},
                "arguments": {"type": "object"}
            },
            "required": ["tool", "arguments"],
            "additionalProperties": false
        }));
    }
    serde_json::json!({"anyOf": branches})
}

/// Render the instruction block for the constrained-output tier.
///
/// Lists every tool like [`render_tools_prompt`], but tells the model to
/// answer with a single JSON object rather than a fenced block, matching
/// [`structured_reply_schema`]. Returns an empty string when there are no
/// tools.
pub fn render_structured_prompt(tools: &[ToolDefinition]) -> String {
    if tools.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "You can call tools. Every reply must be a single JSON object and nothing else.\n\
         To call a tool, reply with: {\"tool\": \"<tool_name>\", \"arguments\": { ... }}\n\
         To give your final answer, reply with: {\"final\": \"<your answer>\"}\n\
         Call at most one tool per reply. Tool results arrive in the next message.\n\n\
         Available tools:\n",
    );
    push_tool_list(&mut out, tools);
    out
}

fn push_tool_list(out: &mut String, tools: &[ToolDefinition]) {
    for tool in tools {
        out.push_str("\n- ");
        out.push_str(&tool.name);
        if !tool.description.is_empty() {
            out.push_str(": ");
            out.push_str(&tool.description);
        }
        out.push('\n');
        if let Ok(schema) = serde_json::to_string(&tool.parameters) {
            out.push_str("  parameters: ");
            out.push_str(&schema);
            out.push('\n');
        }
    }
}

/// A reply produced under [`structured_reply_schema`].
#[derive(Debug, Clone, PartialEq)]
pub enum StructuredReply {
    /// The model answered; the text is the user-visible content.
    Final(String),
    /// The model asked for one tool.
    ToolCall(ToolCall),
    /// The text did not follow the schema and is left for the caller to treat
    /// as ordinary content.
    Unstructured,
}

/// Decode a constrained-output reply into a final answer or a tool call.
///
/// `call_id` is the identifier given to a recovered call; the reply carries
/// none of its own. Text that is not the expected object is reported as
/// [`StructuredReply::Unstructured`] rather than as an error, because a server
/// may ignore the schema it was sent.
pub fn parse_structured_reply(text: &str, call_id: &str) -> StructuredReply {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
        return StructuredReply::Unstructured;
    };
    let Some(object) = value.as_object() else {
        return StructuredReply::Unstructured;
    };
    if let Some(name) = object.get("tool").and_then(|name| name.as_str()) {
        if name.is_empty() {
            return StructuredReply::Unstructured;
        }
        let id = call_id;
        return StructuredReply::ToolCall(match object.get("arguments") {
            None | Some(serde_json::Value::Null) => ToolCall::new(id, name, serde_json::json!({})),
            Some(arguments) if arguments.is_object() => ToolCall::new(id, name, arguments.clone()),
            Some(other) => ToolCall::malformed(
                id,
                name,
                &other.to_string(),
                "arguments must be a JSON object",
            ),
        });
    }
    match object.get("final").and_then(|answer| answer.as_str()) {
        Some(answer) => StructuredReply::Final(answer.to_string()),
        None => StructuredReply::Unstructured,
    }
}

/// Split `tools` into the definitions to offer and the names left out.
///
/// When more than `max_offered` tools are available, tools named in `core`
/// are kept first (in their original order), remaining slots are filled with
/// the other tools in their original order, and the names of everything else
/// are returned so they can be listed in a short note
/// ([`render_more_tools_note`]). `max_offered == 0` disables the limit.
pub fn limit_offered_tools(
    tools: &[ToolDefinition],
    max_offered: usize,
    core: &[String],
) -> (Vec<ToolDefinition>, Vec<String>) {
    if max_offered == 0 || tools.len() <= max_offered {
        return (tools.to_vec(), Vec::new());
    }
    let is_core = |tool: &ToolDefinition| core.contains(&tool.name);
    let mut keep = vec![false; tools.len()];
    let mut kept = 0usize;
    for (index, tool) in tools.iter().enumerate() {
        if kept < max_offered && is_core(tool) {
            keep[index] = true;
            kept += 1;
        }
    }
    for flag in keep.iter_mut() {
        if kept >= max_offered {
            break;
        }
        if !*flag {
            *flag = true;
            kept += 1;
        }
    }
    let mut offered = Vec::with_capacity(max_offered);
    let mut hidden = Vec::with_capacity(tools.len() - max_offered);
    for (tool, keep) in tools.iter().zip(keep) {
        if keep {
            offered.push(tool.clone());
        } else {
            hidden.push(tool.name.clone());
        }
    }
    (offered, hidden)
}

/// Render the note that names tools whose schemas were not offered.
///
/// The model can still request one of them by name using the plaintext call
/// form, which the executor recovers and sends through the same authorization
/// path as any other call. Returns an empty string when nothing was left out.
pub fn render_more_tools_note(hidden: &[String]) -> String {
    if hidden.is_empty() {
        return String::new();
    }
    format!(
        "More tools are available but their parameter schemas are not shown: {}. \
         To use one of them, reply with only a JSON object of the form \
         {{\"tool\": \"<tool_name>\", \"arguments\": {{ ... }}}}.",
        hidden.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str, desc: &str) -> ToolDefinition {
        ToolDefinition {
            name: name.into(),
            description: desc.into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } }
            }),
        }
    }

    #[test]
    fn render_includes_each_tool_name() {
        let tools = vec![tool("read_file", "Read a file"), tool("http_get", "Fetch")];
        let prompt = render_tools_prompt(&tools);
        assert!(prompt.contains("read_file"));
        assert!(prompt.contains("http_get"));
        assert!(prompt.contains("Read a file"));
        // Documents the shim protocol.
        assert!(prompt.contains("\"tool\""));
        assert!(prompt.contains("\"arguments\""));
    }

    #[test]
    fn render_empty_when_no_tools() {
        assert_eq!(render_tools_prompt(&[]), "");
    }

    #[test]
    fn parse_single_call() {
        let text = r#"I'll read it. {"tool": "read_file", "arguments": {"path": "/tmp/x"}}"#;
        let calls = parse_tool_calls(text);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(calls[0].arguments["path"], "/tmp/x");
        assert_eq!(calls[0].id, "shim_call_0");
    }

    #[test]
    fn parse_multiple_calls() {
        let text = r#"
            First: {"tool": "read_file", "arguments": {"path": "/a"}}
            Then: {"tool": "read_file", "arguments": {"path": "/b"}}
        "#;
        let calls = parse_tool_calls(text);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].arguments["path"], "/a");
        assert_eq!(calls[1].arguments["path"], "/b");
        assert_eq!(calls[1].id, "shim_call_1");
    }

    #[test]
    fn parse_fenced_json_block() {
        let text = "Sure, let me do that.\n\n```json\n{\"tool\": \"http_get\", \"arguments\": {\"url\": \"http://x\"}}\n```\n\nDone.";
        let calls = parse_tool_calls(text);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "http_get");
        assert_eq!(calls[0].arguments["url"], "http://x");
    }

    #[test]
    fn parse_handles_synonym_keys() {
        let text = r#"{"name": "list_dir", "args": {"path": "/"}}"#;
        let calls = parse_tool_calls(text);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "list_dir");
        assert_eq!(calls[0].arguments["path"], "/");
    }

    #[test]
    fn parse_no_arg_tool_defaults_empty_object() {
        let text = r#"{"tool": "list_tools"}"#;
        let calls = parse_tool_calls(text);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "list_tools");
        assert!(calls[0].arguments.is_object());
    }

    #[test]
    fn parse_ignores_braces_inside_strings() {
        let text = r#"{"tool": "echo", "arguments": {"text": "a } b { c"}}"#;
        let calls = parse_tool_calls(text);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].arguments["text"], "a } b { c");
    }

    #[test]
    fn parse_empty_for_prose_only() {
        assert!(parse_tool_calls("I think the answer is 42, no tools needed.").is_empty());
    }

    #[test]
    fn parse_empty_for_malformed_or_non_tool_json() {
        // Malformed (unterminated) — never closes.
        assert!(parse_tool_calls(r#"{"tool": "read_file", "arguments": {"#).is_empty());
        // Valid JSON object, but no tool key.
        assert!(parse_tool_calls(r#"{"result": "done", "score": 5}"#).is_empty());
    }
}

#[cfg(test)]
mod tier_tests {
    use super::*;
    use serde_json::json;

    fn tool(name: &str) -> ToolDefinition {
        ToolDefinition {
            name: name.into(),
            description: format!("{name} description"),
            parameters: json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
        }
    }

    #[test]
    fn strip_thinking_removes_leading_blocks_only() {
        assert_eq!(strip_thinking("plain answer"), "plain answer");
        assert_eq!(strip_thinking("<think>scratch</think>answer"), "answer");
        assert_eq!(
            strip_thinking("  <think>a</think>\n<think>b</think>\n\nanswer"),
            "answer"
        );
        // Text after the answer has begun is content, even if it names the tag.
        assert_eq!(
            strip_thinking("answer <think>not reasoning</think> tail"),
            "answer <think>not reasoning</think> tail"
        );
        // A reply cut off while thinking has no visible answer.
        assert_eq!(strip_thinking("<think>never closed"), "");
        // A template that opened the block in the prompt.
        assert_eq!(strip_thinking("scratch work</think>\nanswer"), "answer");
        assert_eq!(strip_thinking(""), "");
    }

    #[test]
    fn a_tool_call_inside_thinking_is_never_recovered() {
        let reply = "<think>maybe {\"tool\":\"write_file\",\"arguments\":{\"path\":\"x\"}}</think>\
                     No change is needed.";
        assert!(parse_tool_calls(&strip_thinking(reply)).is_empty());

        let orphan =
            "{\"tool\":\"write_file\",\"arguments\":{\"path\":\"x\"}}</think>Nothing to do.";
        assert!(parse_tool_calls(&strip_thinking(orphan)).is_empty());

        let unclosed = "<think>{\"tool\":\"write_file\",\"arguments\":{\"path\":\"x\"}}";
        assert!(parse_tool_calls(&strip_thinking(unclosed)).is_empty());
    }

    #[test]
    fn a_tool_call_after_thinking_is_recovered() {
        let reply =
            "<think>I should read {\"tool\":\"write_file\",\"arguments\":{}} no, read it</think>\n\
                     ```json\n{\"tool\":\"read_file\",\"arguments\":{\"path\":\"a.txt\"}}\n```";
        let calls = parse_tool_calls(&strip_thinking(reply));
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(calls[0].arguments, json!({"path":"a.txt"}));
    }

    fn filtered(chunks: &[&str]) -> String {
        let mut filter = ThinkingStreamFilter::new();
        let mut out = String::new();
        for chunk in chunks {
            out.push_str(&filter.push(chunk));
        }
        out.push_str(&filter.finish());
        out
    }

    #[test]
    fn stream_filter_matches_strip_thinking_for_every_split() {
        for text in [
            "plain answer",
            "<think>scratch</think>answer",
            "<think>a</think>\n<think>b</think>answer with <think>later</think>",
            "<think>never closed",
            "<",
            "<thin",
            "<thinker> is not a tag",
            "  leading space",
            "",
        ] {
            let expected = strip_thinking(text);
            // Whole, byte-at-a-time and every two-way split.
            assert_eq!(filtered(&[text]), expected, "whole: {text:?}");
            let pieces: Vec<String> = text.chars().map(String::from).collect();
            let pieces: Vec<&str> = pieces.iter().map(String::as_str).collect();
            assert_eq!(filtered(&pieces), expected, "chars: {text:?}");
            for (split, _) in text.char_indices() {
                assert_eq!(
                    filtered(&[&text[..split], &text[split..]]),
                    expected,
                    "split {split}: {text:?}"
                );
            }
        }
    }

    #[test]
    fn stream_filter_holds_nothing_back_once_the_answer_starts() {
        let mut filter = ThinkingStreamFilter::new();
        assert_eq!(filter.push("<think>x"), "");
        assert_eq!(filter.push("</think>Hel"), "Hel");
        assert_eq!(filter.push("lo <"), "lo <");
        assert_eq!(filter.finish(), "");
    }

    #[test]
    fn structured_schema_offers_a_final_answer_or_one_listed_tool() {
        let schema = structured_reply_schema(&[tool("read_file"), tool("write_file")], &[]);
        let branches = schema["anyOf"].as_array().unwrap();
        assert_eq!(branches.len(), 3);
        assert_eq!(branches[0]["required"], json!(["final"]));
        assert_eq!(
            branches[1]["properties"]["tool"]["enum"],
            json!(["read_file"])
        );
        assert_eq!(
            branches[1]["properties"]["arguments"]["required"],
            json!(["path"])
        );
        assert_eq!(
            branches[2]["properties"]["tool"]["enum"],
            json!(["write_file"])
        );
        for branch in branches {
            assert_eq!(branch["additionalProperties"], false);
        }
        // Tools without an offered schema are callable with free-form arguments.
        let with_hidden = structured_reply_schema(&[tool("read_file")], &["git_log".to_string()]);
        let hidden = with_hidden["anyOf"].as_array().unwrap().last().unwrap();
        assert_eq!(hidden["properties"]["tool"]["enum"], json!(["git_log"]));
        assert_eq!(hidden["properties"]["arguments"], json!({"type":"object"}));
    }

    #[test]
    fn structured_prompt_names_the_reply_forms_and_every_tool() {
        assert_eq!(render_structured_prompt(&[]), "");
        let prompt = render_structured_prompt(&[tool("read_file"), tool("write_file")]);
        assert!(prompt.contains("{\"final\":"));
        assert!(prompt.contains("{\"tool\":"));
        assert!(prompt.contains("- read_file: read_file description"));
        assert!(prompt.contains("- write_file"));
    }

    #[test]
    fn structured_reply_decodes_final_tool_call_and_garbage() {
        assert_eq!(
            parse_structured_reply("{\"final\":\"All done.\"}", "id"),
            StructuredReply::Final("All done.".into())
        );
        assert_eq!(
            parse_structured_reply(
                "  {\"tool\":\"read_file\",\"arguments\":{\"path\":\"a\"}}\n",
                "schema_call_1"
            ),
            StructuredReply::ToolCall(ToolCall::new(
                "schema_call_1",
                "read_file",
                json!({"path":"a"})
            ))
        );
        // Missing arguments mean a no-argument call.
        assert_eq!(
            parse_structured_reply("{\"tool\":\"git_status\"}", "id"),
            StructuredReply::ToolCall(ToolCall::new("id", "git_status", json!({})))
        );
        // Non-object arguments are reported to the model, not executed.
        match parse_structured_reply("{\"tool\":\"read_file\",\"arguments\":\"a\"}", "id") {
            StructuredReply::ToolCall(call) => assert!(call.malformed.is_some()),
            other => panic!("unexpected {other:?}"),
        }
        for text in [
            "not json",
            "[1]",
            "{}",
            "{\"tool\":\"\"}",
            "{\"final\":3}",
            "",
        ] {
            assert_eq!(
                parse_structured_reply(text, "id"),
                StructuredReply::Unstructured,
                "{text:?}"
            );
        }
    }

    #[test]
    fn offered_tools_keep_the_core_set_and_name_the_rest() {
        let tools: Vec<ToolDefinition> = ["a", "read_file", "b", "c", "write_file", "d"]
            .iter()
            .map(|name| tool(name))
            .collect();
        let core = vec!["write_file".to_string(), "read_file".to_string()];

        // Under the limit, or with the limit disabled: untouched.
        for limit in [0, 6, 100] {
            let (offered, hidden) = limit_offered_tools(&tools, limit, &core);
            assert_eq!(offered.len(), 6);
            assert!(hidden.is_empty());
        }

        let (offered, hidden) = limit_offered_tools(&tools, 3, &core);
        let names: Vec<&str> = offered.iter().map(|t| t.name.as_str()).collect();
        // Core tools survive; the remaining slot goes to the first other tool;
        // registry order is preserved.
        assert_eq!(names, vec!["a", "read_file", "write_file"]);
        assert_eq!(hidden, vec!["b", "c", "d"]);

        // More core tools than slots: the first ones in registry order.
        let (offered, hidden) = limit_offered_tools(&tools, 1, &core);
        assert_eq!(offered[0].name, "read_file");
        assert_eq!(hidden.len(), 5);

        let note = render_more_tools_note(&hidden);
        assert!(note.contains("a, b, c, write_file, d"));
        assert!(note.contains("{\"tool\": \"<tool_name>\""));
        assert_eq!(render_more_tools_note(&[]), "");
    }
}
