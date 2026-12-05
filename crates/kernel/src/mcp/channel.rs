//! JSON-RPC 2.0 channels to one MCP server, and the client half of the
//! protocol (`initialize`, `tools/list`, `tools/call`).
//!
//! Two transports carry the same messages: newline-delimited JSON over a
//! byte stream (the stdio transport, whose stream is the standard input and
//! output of a sandboxed server), and Streamable HTTP (one POST per message,
//! answered with JSON or a server-sent event stream).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;

/// Protocol revision this client asks for. Older servers answer with their
/// own revision, which is accepted.
pub(crate) const PROTOCOL_VERSION: &str = "2025-06-18";
/// Largest single message accepted from a server.
pub(crate) const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LIST_PAGES: usize = 32;
const MAX_TOOLS_PER_SERVER: usize = 512;

/// Why an exchange with a server failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum McpError {
    /// The connection is gone (the process exited, the pipe closed, the HTTP
    /// session expired). The server may be restarted.
    Transport(String),
    /// The server did not answer in time.
    Timeout,
    /// The server answered with something that is not valid MCP.
    Protocol(String),
    /// The server returned a JSON-RPC error.
    Remote { code: i64, message: String },
}

impl std::fmt::Display for McpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(reason) => write!(formatter, "MCP connection lost: {reason}"),
            Self::Timeout => formatter.write_str("MCP server did not answer in time"),
            Self::Protocol(reason) => write!(formatter, "invalid MCP message: {reason}"),
            Self::Remote { code, message } => {
                write!(formatter, "MCP server error {code}: {message}")
            }
        }
    }
}

/// One live connection to an MCP server.
#[async_trait::async_trait]
pub(crate) trait Channel: Send + Sync {
    /// Send a request and wait for its result.
    async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, McpError>;
    /// Send a notification (no answer expected).
    async fn notify(&self, method: &str, params: Value) -> Result<(), McpError>;
    /// Whether the connection can still carry messages.
    fn alive(&self) -> bool;
    /// Whether the server announced `notifications/tools/list_changed` since
    /// the last call; reading clears the flag.
    fn take_tools_changed(&self) -> bool;
    /// Close the connection and stop the server process, if any.
    async fn close(&self);
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, McpError>>>>>;

/// What a message from the server is, after classification.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // stdio servers run only on Linux
enum Incoming {
    Response(u64, Result<Value, McpError>),
    Request(Value, String),
    Notification(String),
    Ignored,
}

fn classify(message: &Value) -> Incoming {
    let method = message.get("method").and_then(Value::as_str);
    let id = message.get("id");
    match (method, id) {
        (Some(method), Some(id)) if !id.is_null() => Incoming::Request(id.clone(), method.into()),
        (Some(method), _) => Incoming::Notification(method.into()),
        (None, Some(id)) => {
            let Some(id) = id.as_u64() else {
                return Incoming::Ignored;
            };
            let outcome = match (message.get("result"), message.get("error")) {
                (_, Some(error)) => Err(McpError::Remote {
                    code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .chars()
                        .take(2048)
                        .collect(),
                }),
                (Some(result), None) => Ok(result.clone()),
                (None, None) => Err(McpError::Protocol("response has no result".into())),
            };
            Incoming::Response(id, outcome)
        }
        (None, None) => Incoming::Ignored,
    }
}

/// The answer this client gives to a request from the server. Only `ping`
/// is supported; sampling, roots and elicitation are refused.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn answer_server_request(id: Value, method: &str) -> Value {
    if method == "ping" {
        json!({"jsonrpc": "2.0", "id": id, "result": {}})
    } else {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": "method not supported by this client"}
        })
    }
}

/// Read one newline-terminated message of at most `cap` bytes. `Ok(None)` at
/// end of stream.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    cap: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        let (chunk, done) = match available.iter().position(|byte| *byte == b'\n') {
            Some(end) => (&available[..end], end + 1),
            None => (available, available.len()),
        };
        let complete = done != available.len() || chunk.len() < available.len();
        line.extend_from_slice(chunk);
        reader.consume(done);
        if line.len() > cap {
            return Err(std::io::Error::other("message exceeds the size limit"));
        }
        if complete {
            return Ok(Some(line));
        }
    }
}

/// A JSON-RPC channel over a byte stream: newline-delimited messages, as
/// the MCP stdio transport defines them.
pub(crate) struct StreamChannel {
    writer: Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>>,
    pending: Pending,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    tools_changed: Arc<AtomicBool>,
    reader: tokio::task::JoinHandle<()>,
    /// The server process and anything that must live as long as it (the
    /// egress proxy and its socket directory).
    process: Mutex<Option<Box<dyn std::any::Any + Send>>>,
}

impl StreamChannel {
    /// Start reading `reader` and writing `writer`. `process` is dropped
    /// (which kills a sandboxed child) when the channel closes.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(
        reader: impl AsyncRead + Send + Unpin + 'static,
        writer: impl AsyncWrite + Send + Unpin + 'static,
        process: Option<Box<dyn std::any::Any + Send>>,
    ) -> Self {
        let writer: Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>> =
            Arc::new(tokio::sync::Mutex::new(Box::new(writer)));
        let pending: Pending = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));
        let tools_changed = Arc::new(AtomicBool::new(false));
        let task = {
            let (writer, pending, alive, tools_changed) = (
                writer.clone(),
                pending.clone(),
                alive.clone(),
                tools_changed.clone(),
            );
            tokio::spawn(async move {
                let mut reader = BufReader::new(reader);
                let reason = loop {
                    let line = match read_message(&mut reader, MAX_MESSAGE_BYTES).await {
                        Ok(Some(line)) => line,
                        Ok(None) => break "the server closed its output".to_string(),
                        Err(error) => break error.to_string(),
                    };
                    if line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    let Ok(value) = serde_json::from_slice::<Value>(&line) else {
                        break "the server wrote a line that is not JSON".to_string();
                    };
                    let messages = match value {
                        Value::Array(batch) => batch,
                        single => vec![single],
                    };
                    for message in messages {
                        match classify(&message) {
                            Incoming::Response(id, outcome) => {
                                let waiter = pending.lock().ok().and_then(|mut p| p.remove(&id));
                                if let Some(waiter) = waiter {
                                    let _ = waiter.send(outcome);
                                }
                            }
                            Incoming::Request(id, method) => {
                                let mut answer = answer_server_request(id, &method).to_string();
                                answer.push('\n');
                                let mut writer = writer.lock().await;
                                let _ = writer.write_all(answer.as_bytes()).await;
                                let _ = writer.flush().await;
                            }
                            Incoming::Notification(method) => {
                                if method == "notifications/tools/list_changed" {
                                    tools_changed.store(true, Ordering::Release);
                                }
                            }
                            Incoming::Ignored => {}
                        }
                    }
                };
                alive.store(false, Ordering::Release);
                let waiters: Vec<_> = pending
                    .lock()
                    .map(|mut pending| pending.drain().map(|(_, waiter)| waiter).collect())
                    .unwrap_or_default();
                for waiter in waiters {
                    let _ = waiter.send(Err(McpError::Transport(reason.clone())));
                }
            })
        };
        Self {
            writer,
            pending,
            next_id: AtomicU64::new(1),
            alive,
            tools_changed,
            reader: task,
            process: Mutex::new(process),
        }
    }

    async fn send(&self, message: &Value) -> Result<(), McpError> {
        if !self.alive() {
            return Err(McpError::Transport("the server is not running".into()));
        }
        let mut line = message.to_string();
        line.push('\n');
        let mut writer = self.writer.lock().await;
        let written = async {
            writer.write_all(line.as_bytes()).await?;
            writer.flush().await
        }
        .await;
        written.map_err(|error| {
            self.alive.store(false, Ordering::Release);
            McpError::Transport(error.to_string())
        })
    }
}

#[async_trait::async_trait]
impl Channel for StreamChannel {
    async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (sender, receiver) = oneshot::channel();
        self.pending
            .lock()
            .map_err(|_| McpError::Transport("channel state poisoned".into()))?
            .insert(id, sender);
        let sent = self
            .send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        let outcome = match sent {
            Ok(()) => match tokio::time::timeout(timeout, receiver).await {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(_)) => Err(McpError::Transport("the server stopped".into())),
                Err(_) => Err(McpError::Timeout),
            },
            Err(error) => Err(error),
        };
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(&id);
        }
        outcome
    }

    async fn notify(&self, method: &str, params: Value) -> Result<(), McpError> {
        self.send(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn take_tools_changed(&self) -> bool {
        self.tools_changed.swap(false, Ordering::AcqRel)
    }

    async fn close(&self) {
        self.alive.store(false, Ordering::Release);
        self.reader.abort();
        let _ = self.writer.lock().await.shutdown().await;
        let process = self
            .process
            .lock()
            .ok()
            .and_then(|mut process| process.take());
        drop(process);
    }
}

impl Drop for StreamChannel {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// A Streamable HTTP channel: every message is one POST to the server's
/// endpoint; the answer is a JSON body or a server-sent event stream.
pub(crate) struct HttpChannel {
    client: reqwest::Client,
    url: reqwest::Url,
    token: Option<zeroize::Zeroizing<String>>,
    session: Mutex<Option<String>>,
    protocol: Mutex<Option<String>>,
    next_id: AtomicU64,
    alive: AtomicBool,
    tools_changed: AtomicBool,
}

impl HttpChannel {
    /// A channel through `client`, which must already be pinned to the
    /// admitted addresses and refuse redirects and ambient proxies.
    pub(crate) fn new(
        client: reqwest::Client,
        url: reqwest::Url,
        token: Option<zeroize::Zeroizing<String>>,
    ) -> Self {
        Self {
            client,
            url,
            token,
            session: Mutex::new(None),
            protocol: Mutex::new(None),
            next_id: AtomicU64::new(1),
            alive: AtomicBool::new(true),
            tools_changed: AtomicBool::new(false),
        }
    }

    fn post(&self, body: &Value) -> reqwest::RequestBuilder {
        let mut request = self
            .client
            .post(self.url.clone())
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .json(body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token.as_str());
        }
        if let Some(session) = self.session.lock().ok().and_then(|s| s.clone()) {
            request = request.header("Mcp-Session-Id", session);
        }
        if let Some(protocol) = self.protocol.lock().ok().and_then(|p| p.clone()) {
            request = request.header("MCP-Protocol-Version", protocol);
        }
        request
    }

    async fn body(mut response: reqwest::Response) -> Result<Vec<u8>, McpError> {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| McpError::Transport(error.without_url().to_string()))?
        {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_MESSAGE_BYTES {
                return Err(McpError::Protocol("response exceeds the size limit".into()));
            }
        }
        Ok(body)
    }

    /// Messages in a `text/event-stream` body: each event's `data` lines.
    fn events(body: &str) -> Vec<Value> {
        let mut messages = Vec::new();
        let mut data = String::new();
        for line in body.lines().chain(std::iter::once("")) {
            if line.is_empty() {
                if let Ok(value) = serde_json::from_str::<Value>(&data) {
                    messages.push(value);
                }
                data.clear();
            } else if let Some(rest) = line.strip_prefix("data:") {
                if !data.is_empty() {
                    data.push('\n');
                }
                data.push_str(rest.strip_prefix(' ').unwrap_or(rest));
            }
        }
        messages
    }

    async fn exchange(&self, body: &Value) -> Result<Vec<Value>, McpError> {
        if !self.alive() {
            return Err(McpError::Transport("the HTTP session has ended".into()));
        }
        let response = self
            .post(body)
            .send()
            .await
            .map_err(|error| McpError::Transport(error.without_url().to_string()))?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND
            && self.session.lock().is_ok_and(|s| s.is_some())
        {
            self.alive.store(false, Ordering::Release);
            return Err(McpError::Transport("the HTTP session expired".into()));
        }
        if !status.is_success() {
            return Err(McpError::Protocol(format!("HTTP status {status}")));
        }
        if let Some(session) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.len() <= 256)
        {
            if let Ok(mut current) = self.session.lock() {
                *current = Some(session.to_string());
            }
        }
        let event_stream = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"));
        let body = Self::body(response).await?;
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Vec::new());
        }
        let messages = if event_stream {
            Self::events(&String::from_utf8_lossy(&body))
        } else {
            match serde_json::from_slice::<Value>(&body)
                .map_err(|_| McpError::Protocol("response body is not JSON".into()))?
            {
                Value::Array(batch) => batch,
                single => vec![single],
            }
        };
        Ok(messages)
    }
}

#[async_trait::async_trait]
impl Channel for HttpChannel {
    async fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let messages = tokio::time::timeout(timeout, self.exchange(&body))
            .await
            .map_err(|_| McpError::Timeout)??;
        let mut answer = None;
        for message in &messages {
            match classify(message) {
                Incoming::Response(answered, outcome) if answered == id => answer = Some(outcome),
                Incoming::Notification(method) if method == "notifications/tools/list_changed" => {
                    self.tools_changed.store(true, Ordering::Release);
                }
                _ => {}
            }
        }
        let result =
            answer.ok_or_else(|| McpError::Protocol("no response to the request".into()))?;
        if method == "initialize" {
            if let Some(version) = result
                .as_ref()
                .ok()
                .and_then(|value| value.get("protocolVersion"))
                .and_then(Value::as_str)
            {
                if let Ok(mut protocol) = self.protocol.lock() {
                    *protocol = Some(version.chars().take(32).collect());
                }
            }
        }
        result
    }

    async fn notify(&self, method: &str, params: Value) -> Result<(), McpError> {
        self.exchange(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
            .await
            .map(|_| ())
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn take_tools_changed(&self) -> bool {
        self.tools_changed.swap(false, Ordering::AcqRel)
    }

    async fn close(&self) {
        if !self.alive.swap(false, Ordering::AcqRel) {
            return;
        }
        let session = self.session.lock().ok().and_then(|s| s.clone());
        if let Some(session) = session {
            let mut request = self
                .client
                .delete(self.url.clone())
                .header("Mcp-Session-Id", session);
            if let Some(token) = &self.token {
                request = request.bearer_auth(token.as_str());
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), request.send()).await;
        }
    }
}

/// What a server said about itself in `initialize`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_version: String,
}

/// Open the session: `initialize`, then `notifications/initialized`.
pub(crate) async fn initialize(
    channel: &dyn Channel,
    timeout: Duration,
) -> Result<ServerInfo, McpError> {
    let result = channel
        .request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "starlings", "version": env!("CARGO_PKG_VERSION")},
            }),
            timeout,
        )
        .await?;
    let protocol_version = result
        .get("protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| McpError::Protocol("initialize result has no protocolVersion".into()))?;
    let text = |field: &str| {
        result
            .pointer(&format!("/serverInfo/{field}"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .take(128)
            .collect::<String>()
    };
    let info = ServerInfo {
        name: text("name"),
        version: text("version"),
        protocol_version: protocol_version.chars().take(32).collect(),
    };
    channel
        .notify("notifications/initialized", json!({}))
        .await?;
    Ok(info)
}

/// One tool as a server described it. Every field is untrusted input.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DiscoveredTool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    /// `annotations.readOnlyHint`, if the server set it.
    pub read_only_hint: Option<bool>,
}

/// Every tool the server offers, following `nextCursor` pages up to a bound.
pub(crate) async fn list_tools(
    channel: &dyn Channel,
    timeout: Duration,
) -> Result<Vec<DiscoveredTool>, McpError> {
    let mut tools = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_LIST_PAGES {
        let params = match &cursor {
            Some(cursor) => json!({"cursor": cursor}),
            None => json!({}),
        };
        let page = channel.request("tools/list", params, timeout).await?;
        let listed = page
            .get("tools")
            .and_then(Value::as_array)
            .ok_or_else(|| McpError::Protocol("tools/list result has no tools array".into()))?;
        for tool in listed {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                continue;
            };
            tools.push(DiscoveredTool {
                name: name.to_string(),
                description: tool
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                input_schema: tool.get("inputSchema").cloned().unwrap_or(Value::Null),
                read_only_hint: tool
                    .pointer("/annotations/readOnlyHint")
                    .and_then(Value::as_bool),
            });
            if tools.len() > MAX_TOOLS_PER_SERVER {
                return Err(McpError::Protocol(format!(
                    "server lists more than {MAX_TOOLS_PER_SERVER} tools"
                )));
            }
        }
        cursor = page
            .get("nextCursor")
            .and_then(Value::as_str)
            .map(str::to_string);
        if cursor.is_none() {
            return Ok(tools);
        }
    }
    Err(McpError::Protocol(format!(
        "tools/list did not finish within {MAX_LIST_PAGES} pages"
    )))
}

/// The outcome of `tools/call`: the text the tool returned, whether the
/// server flagged it as an error, and any structured content.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CallOutcome {
    pub text: String,
    pub is_error: bool,
    pub structured: Option<Value>,
}

/// Call one tool by its server-side name.
pub(crate) async fn call_tool(
    channel: &dyn Channel,
    name: &str,
    arguments: Value,
    timeout: Duration,
) -> Result<CallOutcome, McpError> {
    let result = channel
        .request(
            "tools/call",
            json!({"name": name, "arguments": arguments}),
            timeout,
        )
        .await?;
    let mut parts = Vec::new();
    for item in result
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match item.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(text) = item.get("text").and_then(Value::as_str) {
                    parts.push(text.to_string());
                }
            }
            Some("resource") => {
                if let Some(text) = item.pointer("/resource/text").and_then(Value::as_str) {
                    parts.push(text.to_string());
                }
            }
            Some(other) => parts.push(format!("[{other} content omitted]")),
            None => {}
        }
    }
    Ok(CallOutcome {
        text: parts.join("\n"),
        is_error: result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        structured: result.get("structuredContent").cloned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scripted in-memory server: answers `initialize`, `tools/list` and
    /// `tools/call`, and announces a list change when asked.
    fn scripted_server() -> StreamChannel {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (server_read, mut server_write) = tokio::io::split(server);
        tokio::spawn(async move {
            let mut lines = BufReader::new(server_read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let message: Value = serde_json::from_str(&line).unwrap();
                let Some(id) = message.get("id").cloned() else {
                    continue;
                };
                let method = message["method"].as_str().unwrap_or("");
                let mut out = Vec::new();
                let reply = match method {
                    "initialize" => json!({"protocolVersion": "2025-03-26",
                        "serverInfo": {"name": "scripted", "version": "1"}, "capabilities": {}}),
                    "tools/list" if message["params"].get("cursor").is_none() => json!({
                        "tools": [{"name": "a", "inputSchema": {"type": "object"}}],
                        "nextCursor": "p2"}),
                    "tools/list" => json!({"tools": [{"name": "b",
                        "annotations": {"readOnlyHint": true}}]}),
                    "tools/call" => {
                        out.push(json!({"jsonrpc": "2.0", "id": 99, "method": "ping"}));
                        out.push(json!({"jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed"}));
                        json!({"content": [{"type": "text", "text": "echo"},
                            {"type": "image", "data": "AAAA"}], "isError": false})
                    }
                    _ => {
                        out.push(json!({"jsonrpc": "2.0", "id": id,
                            "error": {"code": -32601, "message": "nope"}}));
                        Value::Null
                    }
                };
                if !reply.is_null() {
                    out.push(json!({"jsonrpc": "2.0", "id": id, "result": reply}));
                }
                for message in out {
                    let mut line = message.to_string();
                    line.push('\n');
                    server_write.write_all(line.as_bytes()).await.unwrap();
                }
            }
        });
        let (client_read, client_write) = tokio::io::split(client);
        StreamChannel::new(client_read, client_write, None)
    }

    #[tokio::test]
    async fn stream_channel_speaks_the_client_protocol() {
        let channel = scripted_server();
        let timeout = Duration::from_secs(5);
        let info = initialize(&channel, timeout).await.unwrap();
        assert_eq!(info.name, "scripted");
        assert_eq!(info.protocol_version, "2025-03-26");
        let tools = list_tools(&channel, timeout).await.unwrap();
        assert_eq!(
            tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(tools[1].read_only_hint, Some(true));
        assert!(!channel.take_tools_changed());
        let outcome = call_tool(&channel, "a", json!({}), timeout).await.unwrap();
        assert_eq!(outcome.text, "echo\n[image content omitted]");
        assert!(!outcome.is_error);
        // The list-change notification arrived before the response.
        assert!(channel.take_tools_changed());
        assert!(!channel.take_tools_changed());
        let error = channel
            .request("unknown", json!({}), timeout)
            .await
            .unwrap_err();
        assert!(matches!(error, McpError::Remote { code: -32601, .. }));
        channel.close().await;
        assert!(!channel.alive());
        assert!(matches!(
            channel.request("tools/list", json!({}), timeout).await,
            Err(McpError::Transport(_))
        ));
    }

    #[tokio::test]
    async fn a_dead_server_fails_pending_requests_and_oversized_lines_end_the_session() {
        let (client, server) = tokio::io::duplex(1024);
        let (client_read, client_write) = tokio::io::split(client);
        let channel = StreamChannel::new(client_read, client_write, None);
        drop(server);
        let error = channel
            .request("tools/list", json!({}), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(error, McpError::Transport(_)), "{error:?}");
        assert!(!channel.alive());

        let mut reader = BufReader::new(std::io::Cursor::new(vec![b'x'; 64]));
        assert!(read_message(&mut reader, 16).await.is_err());
        let mut reader = BufReader::new(std::io::Cursor::new(b"{}\n{\"a\":1}".to_vec()));
        assert_eq!(read_message(&mut reader, 16).await.unwrap().unwrap(), b"{}");
        assert_eq!(
            read_message(&mut reader, 16).await.unwrap().unwrap(),
            b"{\"a\":1}"
        );
        assert!(read_message(&mut reader, 16).await.unwrap().is_none());
    }

    #[test]
    fn server_sent_events_carry_one_message_per_event() {
        let body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"x\"}\n\n\
                    data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":1,\"result\":{}}\n\n: comment\n";
        let messages = HttpChannel::events(body);
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[1]["id"], 1);
    }
}
