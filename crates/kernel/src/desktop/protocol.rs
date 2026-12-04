//! Wire protocol between the kernel and the desktop helper process.
//!
//! The helper is a separate process so the operating system's accessibility
//! permission attaches to one small binary and killing it is a kill switch.
//! The two sides exchange length-prefixed JSON frames over a byte stream
//! (the helper's standard input and output, or a Unix socket):
//!
//! ```text
//! frame    = length:u32 (big endian)  payload:JSON (UTF-8, at most 32 MiB)
//! → {"hello": {"version": 1, "token": "<per-launch token>"}}
//! ← {"ok": {"version": 1, "backend": "atspi", "platform": "linux"}}   or   {"error": "…"}
//! → {"id": 7, "op": "tree", "window": "w1", "max_depth": 12, "max_nodes": 400}
//! ← {"id": 7, "ok": { … }}                                           or   {"id": 7, "error": "…"}
//! ```
//!
//! The first frame must be the hello. A helper refuses any other protocol
//! version and any token that is not the one it was launched with, and then
//! closes the stream. One kernel talks to one helper; requests are answered
//! in order. Both halves live here so a fake helper can be served in-process
//! by tests and the real helper binary shares the code.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::{AppWindow, DesktopDriver, RawInput, Rect, TreeLimits, UiAction, UiNode, UiOutline};

/// Version of the helper protocol. Both sides must match exactly.
pub const PROTOCOL_VERSION: u32 = 1;
/// Largest frame either side accepts.
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
/// Environment variable through which the kernel hands the helper its
/// per-launch token.
pub const TOKEN_ENV: &str = "STARLINGS_DESKTOP_HELPER_TOKEN";

type Reader = Box<dyn AsyncRead + Send + Unpin>;
type Writer = Box<dyn AsyncWrite + Send + Unpin>;

/// Write one frame.
pub async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    value: &Value,
) -> Result<(), String> {
    let payload = serde_json::to_vec(value).map_err(|_| "frame is not serialisable".to_string())?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err("frame exceeds the protocol limit".into());
    }
    let length = u32::try_from(payload.len()).map_err(|_| "frame is too large".to_string())?;
    writer
        .write_all(&length.to_be_bytes())
        .await
        .map_err(|_| "desktop helper stream closed".to_string())?;
    writer
        .write_all(&payload)
        .await
        .map_err(|_| "desktop helper stream closed".to_string())?;
    writer
        .flush()
        .await
        .map_err(|_| "desktop helper stream closed".to_string())
}

/// Read one frame. `Ok(None)` is a clean end of stream.
pub async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<Option<Value>, String> {
    let mut header = [0_u8; 4];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err("desktop helper stream failed".into()),
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_FRAME_BYTES {
        return Err("frame exceeds the protocol limit".into());
    }
    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .await
        .map_err(|_| "desktop helper stream closed mid-frame".to_string())?;
    serde_json::from_slice(&payload)
        .map(Some)
        .map_err(|_| "frame is not valid JSON".to_string())
}

/// A fresh per-launch token (256 bits, hex).
pub fn new_token() -> String {
    let mut bytes = [0_u8; 32];
    for chunk in bytes.chunks_mut(16) {
        chunk.copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn tokens_equal(left: &str, right: &str) -> bool {
    // Constant time over the longer input.
    let (left, right) = (left.as_bytes(), right.as_bytes());
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= usize::from(a ^ b);
    }
    difference == 0
}

/// What a helper says about itself in the handshake.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HelperInfo {
    /// Accessibility backend (`atspi`, `fake`).
    pub backend: String,
    /// Platform the helper runs on.
    pub platform: String,
}

/// Serve `driver` to one kernel over a byte stream until the stream ends.
/// The peer must first present `token` and [`PROTOCOL_VERSION`]. When the
/// stream ends, requests still running are abandoned: a helper whose kernel
/// went away does nothing further.
pub async fn serve<R, W>(
    driver: Arc<dyn DesktopDriver>,
    mut reader: R,
    writer: W,
    token: &str,
    info: HelperInfo,
) -> Result<(), String>
where
    R: AsyncRead + Send + Unpin,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    let hello = read_frame(&mut reader)
        .await?
        .ok_or_else(|| "stream closed before the handshake".to_string())?;
    let refuse = |reason: &'static str| {
        let writer = Arc::clone(&writer);
        async move {
            let _ = write_frame(&mut *writer.lock().await, &json!({"error": reason})).await;
            Err::<(), String>(reason.to_string())
        }
    };
    let Some(greeting) = hello.get("hello") else {
        return refuse("the first frame must be the hello").await;
    };
    if greeting.get("version").and_then(Value::as_u64) != Some(u64::from(PROTOCOL_VERSION)) {
        return refuse("unsupported desktop helper protocol version").await;
    }
    let presented = greeting.get("token").and_then(Value::as_str).unwrap_or("");
    if token.is_empty() || !tokens_equal(presented, token) {
        return refuse("desktop helper token mismatch").await;
    }
    write_frame(
        &mut *writer.lock().await,
        &json!({"ok": {
            "version": PROTOCOL_VERSION,
            "backend": info.backend,
            "platform": info.platform,
        }}),
    )
    .await?;

    let running = CancellationToken::new();
    let _abandon = running.clone().drop_guard();
    loop {
        let Some(request) = read_frame(&mut reader).await? else {
            return Ok(());
        };
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let driver = Arc::clone(&driver);
        let writer = Arc::clone(&writer);
        let running = running.clone();
        tokio::spawn(async move {
            let outcome = tokio::select! {
                () = running.cancelled() => return,
                outcome = dispatch(driver.as_ref(), &request) => outcome,
            };
            let frame = match outcome {
                Ok(value) => json!({"id": id, "ok": value}),
                Err(error) => json!({"id": id, "error": error}),
            };
            let _ = write_frame(&mut *writer.lock().await, &frame).await;
        });
    }
}

fn text<'a>(request: &'a Value, name: &str) -> Result<&'a str, String> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("request has no '{name}'"))
}

fn number(request: &Value, name: &str) -> Result<u64, String> {
    request
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("request has no '{name}'"))
}

fn decode<T: serde::de::DeserializeOwned>(request: &Value, name: &str) -> Result<T, String> {
    serde_json::from_value(request.get(name).cloned().unwrap_or(Value::Null))
        .map_err(|_| format!("request has an invalid '{name}'"))
}

fn encode<T: serde::Serialize>(value: &T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|_| "result is not serialisable".to_string())
}

async fn dispatch(driver: &dyn DesktopDriver, request: &Value) -> Result<Value, String> {
    use base64::Engine;
    match text(request, "op")? {
        "apps" => encode(&driver.apps().await?),
        "tree" => {
            let limits = TreeLimits {
                max_depth: u16::try_from(number(request, "max_depth")?).unwrap_or(u16::MAX),
                max_nodes: u32::try_from(number(request, "max_nodes")?).unwrap_or(u32::MAX),
            };
            encode(&driver.tree(text(request, "window")?, limits).await?)
        }
        "node" => encode(
            &driver
                .node(text(request, "window")?, number(request, "node")?)
                .await?,
        ),
        "act" => {
            let action: UiAction = decode(request, "action")?;
            driver
                .act(text(request, "window")?, number(request, "node")?, &action)
                .await?;
            Ok(Value::Null)
        }
        "read" => Ok(Value::String(
            driver
                .read(
                    text(request, "window")?,
                    number(request, "node")?,
                    usize::try_from(number(request, "max_chars")?).unwrap_or(usize::MAX),
                )
                .await?,
        )),
        "screenshot" => {
            let region: Option<Rect> = decode(request, "region")?;
            let png = driver.screenshot(text(request, "window")?, region).await?;
            Ok(Value::String(
                base64::engine::general_purpose::STANDARD.encode(png),
            ))
        }
        "focus_window" => {
            driver.focus_window(text(request, "window")?).await?;
            Ok(Value::Null)
        }
        "raw_input" => {
            let input: RawInput = decode(request, "input")?;
            driver.raw_input(text(request, "window")?, &input).await?;
            Ok(Value::Null)
        }
        other => Err(format!("unknown desktop helper operation '{other}'")),
    }
}

/// The kernel's end of a helper connection. It implements
/// [`DesktopDriver`] by forwarding every call.
pub struct HelperClient {
    io: tokio::sync::Mutex<(Reader, Writer)>,
    next: AtomicU64,
    closed: CancellationToken,
    info: HelperInfo,
}

impl HelperClient {
    /// Perform the handshake over an established stream.
    pub async fn connect<R, W>(reader: R, writer: W, token: &str) -> Result<Self, String>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let mut reader: Reader = Box::new(reader);
        let mut writer: Writer = Box::new(writer);
        write_frame(
            &mut writer,
            &json!({"hello": {"version": PROTOCOL_VERSION, "token": token}}),
        )
        .await?;
        let reply = read_frame(&mut reader).await?.ok_or_else(|| {
            "the desktop helper closed the stream during the handshake".to_string()
        })?;
        if let Some(error) = reply.get("error").and_then(Value::as_str) {
            return Err(format!(
                "the desktop helper refused the connection: {}",
                crate::browser::outline::bounded_label(error, 200)
            ));
        }
        let ok = reply
            .get("ok")
            .ok_or_else(|| "the desktop helper sent an invalid handshake".to_string())?;
        if ok.get("version").and_then(Value::as_u64) != Some(u64::from(PROTOCOL_VERSION)) {
            return Err("the desktop helper speaks a different protocol version".into());
        }
        Ok(Self {
            io: tokio::sync::Mutex::new((reader, writer)),
            next: AtomicU64::new(1),
            closed: CancellationToken::new(),
            info: HelperInfo {
                backend: ok["backend"].as_str().unwrap_or("").to_string(),
                platform: ok["platform"].as_str().unwrap_or("").to_string(),
            },
        })
    }

    /// What the helper said about itself.
    pub fn info(&self) -> &HelperInfo {
        &self.info
    }

    /// Whether the connection was closed.
    pub fn is_closed(&self) -> bool {
        self.closed.is_cancelled()
    }

    /// Close the connection. Pending and later calls fail.
    pub fn close(&self) {
        self.closed.cancel();
    }

    async fn call(&self, mut request: Value) -> Result<Value, String> {
        const GONE: &str = "the desktop helper is not running";
        if self.closed.is_cancelled() {
            return Err(GONE.into());
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        request["id"] = id.into();
        // An exchange that is abandoned part-way (the caller was cancelled,
        // or the stream failed) leaves the stream out of step, so it closes
        // the connection: the launcher then replaces the helper.
        let abandoned = self.closed.clone().drop_guard();
        let exchange = async {
            let mut io = self.io.lock().await;
            let (reader, writer) = &mut *io;
            write_frame(writer, &request).await?;
            let reply = read_frame(reader).await?.ok_or_else(|| GONE.to_string())?;
            if reply.get("id").and_then(Value::as_u64) != Some(id) {
                return Err("the desktop helper stream is out of step".to_string());
            }
            Ok(match reply.get("error").and_then(Value::as_str) {
                Some(error) => Err(crate::browser::outline::bounded_label(error, 400)),
                None => Ok(reply.get("ok").cloned().unwrap_or(Value::Null)),
            })
        };
        let outcome = tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(GONE.to_string()),
            outcome = exchange => outcome,
        };
        match outcome {
            // The helper answered (with a result or an error of its own):
            // the stream is intact.
            Ok(answer) => {
                let _ = abandoned.disarm();
                answer
            }
            Err(error) => Err(error),
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, String> {
    serde_json::from_value(value)
        .map_err(|_| "the desktop helper sent an invalid result".to_string())
}

#[async_trait::async_trait]
impl DesktopDriver for HelperClient {
    async fn apps(&self) -> Result<Vec<AppWindow>, String> {
        parse(self.call(json!({"op": "apps"})).await?)
    }

    async fn tree(&self, window: &str, limits: TreeLimits) -> Result<UiOutline, String> {
        parse(
            self.call(json!({
                "op": "tree",
                "window": window,
                "max_depth": limits.max_depth,
                "max_nodes": limits.max_nodes,
            }))
            .await?,
        )
    }

    async fn node(&self, window: &str, node: u64) -> Result<UiNode, String> {
        parse(
            self.call(json!({"op": "node", "window": window, "node": node}))
                .await?,
        )
    }

    async fn act(&self, window: &str, node: u64, action: &UiAction) -> Result<(), String> {
        self.call(json!({"op": "act", "window": window, "node": node, "action": action}))
            .await
            .map(|_| ())
    }

    async fn read(&self, window: &str, node: u64, max_chars: usize) -> Result<String, String> {
        parse(
            self.call(json!({
                "op": "read",
                "window": window,
                "node": node,
                "max_chars": max_chars,
            }))
            .await?,
        )
    }

    async fn screenshot(&self, window: &str, region: Option<Rect>) -> Result<Vec<u8>, String> {
        use base64::Engine;
        let encoded: String = parse(
            self.call(json!({"op": "screenshot", "window": window, "region": region}))
                .await?,
        )?;
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| "the desktop helper sent an invalid screenshot".to_string())
    }

    async fn focus_window(&self, window: &str) -> Result<(), String> {
        self.call(json!({"op": "focus_window", "window": window}))
            .await
            .map(|_| ())
    }

    async fn raw_input(&self, window: &str, input: &RawInput) -> Result<(), String> {
        self.call(json!({"op": "raw_input", "window": window, "input": input}))
            .await
            .map(|_| ())
    }

    async fn stop(&self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_round_trip_and_oversized_frames_are_refused() {
        let (mut left, mut right) = tokio::io::duplex(1024);
        write_frame(&mut left, &json!({"a": 1})).await.unwrap();
        assert_eq!(read_frame(&mut right).await.unwrap(), Some(json!({"a": 1})));
        drop(left);
        assert_eq!(read_frame(&mut right).await.unwrap(), None);

        let (mut left, mut right) = tokio::io::duplex(1024);
        left.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        assert!(read_frame(&mut right).await.is_err());
    }

    #[test]
    fn tokens_are_long_unique_and_compared_in_full() {
        let (first, second) = (new_token(), new_token());
        assert_eq!(first.len(), 64);
        assert_ne!(first, second);
        assert!(tokens_equal(&first, &first));
        assert!(!tokens_equal(&first, &second));
        assert!(!tokens_equal(&first, &first[..63]));
        assert!(!tokens_equal("", &first));
    }
}
