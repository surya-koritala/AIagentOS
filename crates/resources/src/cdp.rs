//! Chromium driver for the kernel's browser subsystem, over the DevTools
//! protocol (CDP).
//!
//! This is the low-level half of browser control: it starts a Chromium the
//! operator already has (it never downloads one), routes all of its traffic
//! through the kernel's egress proxy, and performs operations on elements
//! named by backend DOM node id. Everything that is policy — which hosts are
//! reachable, how an action is classified, whether it needs an approval —
//! lives in `kernel::browser`.
//!
//! Protocol messages are sent as raw JSON rather than through generated
//! types, so a newer Chromium that adds fields or enum values does not break
//! decoding.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::types::MethodId;
use chromiumoxide::{Command, Method, Page};
use futures::StreamExt;
use kernel::browser::{
    AxNode, BrowserDriver, BrowserLaunch, BrowserPage, ElementFacts, LiveElement, PageLocation,
};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

const LAUNCH_TIMEOUT: Duration = Duration::from_secs(15);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const LOAD_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SCREENSHOT_BYTES: usize = 8 * 1024 * 1024;
const OBJECT_GROUP: &str = "starlings";

/// One CDP command with untyped parameters and result.
#[derive(Debug, Clone)]
struct RawCommand {
    method: &'static str,
    params: Value,
}

impl serde::Serialize for RawCommand {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.params.serialize(serializer)
    }
}

impl Method for RawCommand {
    fn identifier(&self) -> MethodId {
        Cow::Borrowed(self.method)
    }
}

impl Command for RawCommand {
    type Response = Value;
}

/// Reads the DOM facts the kernel's action classifier needs. Runs with the
/// element as `this`.
const FACTS_FUNCTION: &str = r#"function() {
  const el = this;
  const attr = (node, name) => (node && node.getAttribute && node.getAttribute(name)) || '';
  const cut = (text, n) => String(text || '').replace(/\s+/g, ' ').trim().slice(0, n);
  const tag = (el.tagName || '').toLowerCase();
  const form = el.form || (el.closest ? el.closest('form') : null);
  const type = (attr(el, 'type') || (tag === 'button' ? 'submit' : '')).toLowerCase();
  const submitTypes = ['submit', 'image'];
  const isSubmitControl = !!form && (
    (tag === 'button' && submitTypes.concat(['']).includes((attr(el, 'type') || '').toLowerCase())) ||
    (tag === 'input' && submitTypes.includes(type)));
  let method = '';
  let action = '';
  let hasPassword = false;
  let hasPayment = false;
  let submitLabel = '';
  if (form) {
    method = (attr(el, 'formmethod') || attr(form, 'method') || 'get').toLowerCase();
    try {
      action = new URL(attr(el, 'formaction') || attr(form, 'action') || '', document.baseURI).href;
    } catch (_) { action = ''; }
    const fields = Array.from(form.elements || []).slice(0, 200);
    hasPassword = fields.some(f => (attr(f, 'type') || '').toLowerCase() === 'password');
    hasPayment = fields.some(f => /(^|\s)cc-(number|csc|exp|exp-month|exp-year)(\s|$)/
      .test((attr(f, 'autocomplete') || '').toLowerCase()));
    submitLabel = cut(fields
      .filter(f => {
        const t = (attr(f, 'type') || '').toLowerCase();
        const n = (f.tagName || '').toLowerCase();
        return (n === 'button' && (t === '' || t === 'submit')) || (n === 'input' && submitTypes.includes(t));
      })
      .map(f => [f.innerText, f.value, attr(f, 'aria-label'), attr(f, 'name'), attr(f, 'id')].join(' '))
      .join(' | '), 400);
  }
  let href = '';
  if (tag === 'a' || tag === 'area') {
    try { href = attr(el, 'href') ? new URL(attr(el, 'href'), document.baseURI).href : ''; }
    catch (_) { href = ''; }
  }
  return {
    tag: tag,
    input_type: tag === 'input' || tag === 'button' ? type : '',
    name_attr: cut(attr(el, 'name'), 120),
    id_attr: cut(attr(el, 'id'), 120),
    autocomplete: cut(attr(el, 'autocomplete'), 120).toLowerCase(),
    placeholder: cut(attr(el, 'placeholder'), 200),
    label_text: cut([attr(el, 'aria-label'), attr(el, 'title'),
      (tag === 'input' && ['submit', 'button', 'reset'].includes(type)) ? el.value : '',
      (tag === 'input' || tag === 'textarea' || tag === 'select') ? '' : el.innerText].join(' | '), 400),
    href: href.slice(0, 2048),
    download: (tag === 'a' || tag === 'area') && el.hasAttribute('download'),
    in_form: !!form,
    form_action: action.slice(0, 2048),
    form_method: method,
    submits_form: isSubmitControl,
    form_has_password: hasPassword,
    form_has_payment: hasPayment,
    form_submit_label: submitLabel,
    editable: !!el.isContentEditable
  };
}"#;

const CLICK_FUNCTION: &str = r#"function() {
  if (this.scrollIntoView) this.scrollIntoView({block: 'center', inline: 'center'});
  // Keep the navigation in the one tab the kernel watches.
  if ((this.tagName === 'A' || this.tagName === 'AREA') && this.target && this.target !== '_self') {
    this.target = '_self';
  }
  if (this.form && this.form.target && this.form.target !== '_self') this.form.target = '_self';
  this.click();
}"#;

const FOCUS_FUNCTION: &str = r#"function(selectAll) {
  if (this.scrollIntoView) this.scrollIntoView({block: 'center', inline: 'center'});
  this.focus();
  if (!selectAll) return;
  if (typeof this.select === 'function') { this.select(); }
  else if (this.isContentEditable) {
    const range = document.createRange();
    range.selectNodeContents(this);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  }
}"#;

const SCROLL_FUNCTION: &str = r#"function() {
  if (this.scrollIntoView) this.scrollIntoView({block: 'center', inline: 'center'});
}"#;

const CLEAR_FUNCTION: &str = r#"function() {
  if ('value' in this) { this.value = ''; } else if (this.isContentEditable) { this.textContent = ''; }
  this.dispatchEvent(new Event('input', {bubbles: true}));
  this.dispatchEvent(new Event('change', {bubbles: true}));
}"#;

const SUBMIT_FUNCTION: &str = r#"function() {
  const form = this.form || (this.closest ? this.closest('form') : null);
  if (!form) return false;
  if (form.target && form.target !== '_self') form.target = '_self';
  if (typeof form.requestSubmit === 'function') form.requestSubmit(); else form.submit();
  return true;
}"#;

const SELECT_FUNCTION: &str = r#"function(wanted) {
  if ((this.tagName || '').toLowerCase() !== 'select') throw new Error('not a select element');
  const options = Array.from(this.options);
  const option = options.find(o => o.value === wanted) ||
    options.find(o => (o.label || o.text || '').trim() === wanted.trim());
  if (!option) throw new Error('no such option');
  if (option.disabled) throw new Error('option is disabled');
  this.value = option.value;
  this.dispatchEvent(new Event('input', {bubbles: true}));
  this.dispatchEvent(new Event('change', {bubbles: true}));
  return (option.label || option.text || '').trim().slice(0, 200);
}"#;

const TEXT_FUNCTION: &str = r#"function(limit) {
  let text = this.innerText;
  if (!text && 'value' in this && typeof this.value === 'string' &&
      (this.getAttribute('type') || '').toLowerCase() !== 'password') text = this.value;
  if (!text) text = this.textContent || '';
  return String(text).slice(0, limit);
}"#;

/// Starts Chromium processes for the kernel's browser subsystem.
#[derive(Debug, Default, Clone, Copy)]
pub struct ChromiumDriver;

impl ChromiumDriver {
    /// A driver ready to be installed with
    /// `AgentKernelImpl::install_browser_driver`.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl BrowserDriver for ChromiumDriver {
    async fn launch(&self, launch: BrowserLaunch) -> Result<Arc<dyn BrowserPage>, String> {
        let mut builder = BrowserConfig::builder()
            .new_headless_mode()
            .respect_https_errors()
            .disable_cache()
            .chrome_executable(&launch.executable)
            .user_data_dir(&launch.profile_dir)
            .window_size(1280, 900)
            .launch_timeout(LAUNCH_TIMEOUT)
            .request_timeout(COMMAND_TIMEOUT)
            .args([
                // Every request — loopback included — goes through the
                // kernel's egress proxy; nothing may bypass it.
                format!("--proxy-server=http://{}", launch.proxy),
                "--proxy-bypass-list=<-loopback>".to_string(),
                // No name resolution in the browser: the proxy resolves and
                // pins addresses itself.
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1".to_string(),
                // Transports that would not use the HTTP proxy.
                "--disable-quic".to_string(),
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
                "--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
                "--disable-component-update".to_string(),
                "--disable-domain-reliability".to_string(),
                "--disable-features=AutofillServerCommunication,OptimizationHints,MediaRouter,DnsOverHttps,Translate".to_string(),
                "--disable-notifications".to_string(),
                "--disable-search-engine-choice-screen".to_string(),
                "--no-service-autorun".to_string(),
                "--no-default-browser-check".to_string(),
            ]);
        if launch.no_sandbox {
            builder = builder.no_sandbox();
        }
        let config = builder
            .build()
            .map_err(|_| "browser configuration failed".to_string())?;
        let (mut browser, mut handler) =
            tokio::time::timeout(LAUNCH_TIMEOUT, Browser::launch(config))
                .await
                .map_err(|_| "browser launch timed out".to_string())?
                .map_err(|_| "browser failed to start".to_string())?;
        // Keep draining on decode errors: a newer Chromium may send events
        // this protocol version does not know.
        let handler = tokio::spawn(async move { while handler.next().await.is_some() {} });

        let opened = async {
            let deny_downloads = RawCommand {
                method: "Browser.setDownloadBehavior",
                params: json!({"behavior": "deny"}),
            };
            tokio::time::timeout(COMMAND_TIMEOUT, browser.execute(deny_downloads))
                .await
                .map_err(|_| "browser download policy timed out".to_string())?
                .map_err(|_| "browser download policy failed".to_string())?;
            tokio::time::timeout(COMMAND_TIMEOUT, browser.new_page("about:blank"))
                .await
                .map_err(|_| "browser page creation timed out".to_string())?
                .map_err(|_| "browser page creation failed".to_string())
        }
        .await;
        match opened {
            Ok(page) => Ok(Arc::new(ChromiumPage {
                browser: Mutex::new(Some(browser)),
                page,
                handler,
            })),
            Err(error) => {
                shutdown(&mut browser).await;
                handler.abort();
                Err(error)
            }
        }
    }
}

async fn shutdown(browser: &mut Browser) {
    let closed = tokio::time::timeout(SHUTDOWN_TIMEOUT, browser.close()).await;
    if !matches!(closed, Ok(Ok(_))) {
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, browser.kill()).await;
    }
    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, browser.wait()).await;
}

struct ChromiumPage {
    browser: Mutex<Option<Browser>>,
    page: Page,
    handler: JoinHandle<()>,
}

impl Drop for ChromiumPage {
    fn drop(&mut self) {
        self.handler.abort();
    }
}

impl ChromiumPage {
    async fn command(&self, method: &'static str, params: Value) -> Result<Value, String> {
        let response = tokio::time::timeout(
            COMMAND_TIMEOUT,
            self.page.execute(RawCommand { method, params }),
        )
        .await
        .map_err(|_| format!("browser command {method} timed out"))?
        // Protocol errors can quote page content; report only the method.
        .map_err(|_| format!("browser command {method} failed"))?;
        Ok(response.result)
    }

    async fn evaluate(&self, expression: &str) -> Result<Value, String> {
        let result = self
            .command(
                "Runtime.evaluate",
                json!({"expression": expression, "returnByValue": true}),
            )
            .await?;
        if result.get("exceptionDetails").is_some() {
            return Err("page script failed".into());
        }
        Ok(result["result"]["value"].clone())
    }

    /// Call `function` with the element as `this`.
    async fn call_on(
        &self,
        node: i64,
        function: &str,
        arguments: Vec<Value>,
        user_gesture: bool,
    ) -> Result<Value, String> {
        let resolved = self
            .command(
                "DOM.resolveNode",
                json!({"backendNodeId": node, "objectGroup": OBJECT_GROUP}),
            )
            .await
            .map_err(|_| "the element no longer exists".to_string())?;
        let object_id = resolved["object"]["objectId"]
            .as_str()
            .ok_or_else(|| "the element no longer exists".to_string())?
            .to_string();
        let result = self
            .command(
                "Runtime.callFunctionOn",
                json!({
                    "objectId": object_id,
                    "functionDeclaration": function,
                    "arguments": arguments.into_iter().map(|value| json!({"value": value})).collect::<Vec<_>>(),
                    "returnByValue": true,
                    "userGesture": user_gesture,
                }),
            )
            .await;
        let _ = self
            .command(
                "Runtime.releaseObjectGroup",
                json!({"objectGroup": OBJECT_GROUP}),
            )
            .await;
        let result = result?;
        if let Some(details) = result.get("exceptionDetails") {
            let reason = details["exception"]["description"]
                .as_str()
                .and_then(|description| description.lines().next())
                .unwrap_or("page script failed");
            return Err(reason.chars().take(120).collect());
        }
        Ok(result["result"]["value"].clone())
    }

    /// Wait for an in-flight navigation, if any, to finish loading.
    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let started = Instant::now();
        while started.elapsed() < LOAD_TIMEOUT {
            if let Ok(Value::String(state)) = self.evaluate("document.readyState").await {
                if state == "complete" {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn key(&self, key: &str) -> Result<(), String> {
        let (code, virtual_key, text) = match key {
            "Enter" => ("Enter", 13, Some("\r")),
            "Space" => ("Space", 32, Some(" ")),
            "Tab" => ("Tab", 9, None),
            "Escape" => ("Escape", 27, None),
            "Backspace" => ("Backspace", 8, None),
            "Delete" => ("Delete", 46, None),
            "ArrowUp" => ("ArrowUp", 38, None),
            "ArrowDown" => ("ArrowDown", 40, None),
            "ArrowLeft" => ("ArrowLeft", 37, None),
            "ArrowRight" => ("ArrowRight", 39, None),
            "Home" => ("Home", 36, None),
            "End" => ("End", 35, None),
            "PageUp" => ("PageUp", 33, None),
            "PageDown" => ("PageDown", 34, None),
            _ => return Err("unsupported key".into()),
        };
        let dom_key = if key == "Space" { " " } else { key };
        let mut down = json!({
            "type": if text.is_some() { "keyDown" } else { "rawKeyDown" },
            "key": dom_key,
            "code": code,
            "windowsVirtualKeyCode": virtual_key,
            "nativeVirtualKeyCode": virtual_key,
        });
        if let Some(text) = text {
            down["text"] = text.into();
            down["unmodifiedText"] = text.into();
        }
        self.command("Input.dispatchKeyEvent", down).await?;
        self.command(
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": dom_key,
                "code": code,
                "windowsVirtualKeyCode": virtual_key,
                "nativeVirtualKeyCode": virtual_key,
            }),
        )
        .await?;
        Ok(())
    }
}

fn ax_text(value: &Value) -> String {
    match &value["value"] {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn ax_node(raw: &Value) -> AxNode {
    let mut node = AxNode {
        id: raw["nodeId"].as_str().unwrap_or_default().to_string(),
        parent: raw["parentId"].as_str().map(str::to_string),
        ignored: raw["ignored"].as_bool().unwrap_or(false),
        role: ax_text(&raw["role"]),
        name: ax_text(&raw["name"]),
        value: ax_text(&raw["value"]),
        dom_node: raw["backendDOMNodeId"].as_i64(),
        ..AxNode::default()
    };
    for property in raw["properties"].as_array().into_iter().flatten() {
        let value = &property["value"]["value"];
        match property["name"].as_str().unwrap_or_default() {
            "focused" => node.focused = value.as_bool().unwrap_or(false),
            "disabled" => node.disabled = value.as_bool().unwrap_or(false),
            "required" => node.required = value.as_bool().unwrap_or(false),
            "expanded" => node.expanded = value.as_bool(),
            "checked" | "pressed" => {
                node.checked = Some(match value {
                    Value::String(text) => text.clone(),
                    Value::Bool(flag) => flag.to_string(),
                    other => other.to_string(),
                })
            }
            _ => {}
        }
    }
    node
}

#[async_trait::async_trait]
impl BrowserPage for ChromiumPage {
    async fn navigate(&self, url: &str) -> Result<(), String> {
        let result = self.command("Page.navigate", json!({"url": url})).await?;
        if let Some(error) = result["errorText"].as_str().filter(|text| !text.is_empty()) {
            // `net::ERR_…` codes only; never the URL.
            let code: String = error.chars().take(60).collect();
            return Err(format!("navigation failed ({code})"));
        }
        self.settle().await;
        Ok(())
    }

    async fn back(&self) -> Result<bool, String> {
        let history = self.command("Page.getNavigationHistory", json!({})).await?;
        let index = history["currentIndex"].as_u64().unwrap_or(0) as usize;
        if index == 0 {
            return Ok(false);
        }
        let Some(entry) = history["entries"][index - 1]["id"].as_i64() else {
            return Ok(false);
        };
        self.command("Page.navigateToHistoryEntry", json!({"entryId": entry}))
            .await?;
        self.settle().await;
        Ok(true)
    }

    async fn location(&self) -> Result<PageLocation, String> {
        let tree = self.command("Page.getFrameTree", json!({})).await?;
        let frame = &tree["frameTree"]["frame"];
        let title = match self.evaluate("document.title").await {
            Ok(Value::String(title)) => title,
            _ => String::new(),
        };
        Ok(PageLocation {
            url: frame["url"].as_str().unwrap_or_default().to_string(),
            title,
            document: frame["loaderId"].as_str().unwrap_or_default().to_string(),
        })
    }

    async fn accessibility_tree(&self) -> Result<Vec<AxNode>, String> {
        let tree = self
            .command("Accessibility.getFullAXTree", json!({}))
            .await?;
        Ok(tree["nodes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(ax_node)
            .collect())
    }

    async fn element_facts(&self, node: i64) -> Result<ElementFacts, String> {
        let value = self
            .call_on(node, FACTS_FUNCTION, Vec::new(), false)
            .await?;
        serde_json::from_value(value).map_err(|_| "element facts were malformed".to_string())
    }

    async fn element(&self, node: i64) -> Result<LiveElement, String> {
        let facts = self.element_facts(node).await?;
        let partial = self
            .command(
                "Accessibility.getPartialAXTree",
                json!({"backendNodeId": node, "fetchRelatives": false}),
            )
            .await?;
        let described = partial["nodes"]
            .as_array()
            .and_then(|nodes| nodes.first())
            .map(ax_node)
            .ok_or_else(|| "the element no longer exists".to_string())?;
        Ok(LiveElement {
            role: described.role,
            name: described.name,
            facts,
        })
    }

    async fn click(&self, node: i64) -> Result<(), String> {
        self.call_on(node, CLICK_FUNCTION, Vec::new(), true).await?;
        self.settle().await;
        Ok(())
    }

    async fn type_text(&self, node: i64, text: &str, submit: bool) -> Result<(), String> {
        self.call_on(node, FOCUS_FUNCTION, vec![Value::Bool(true)], true)
            .await?;
        if text.is_empty() {
            self.call_on(node, CLEAR_FUNCTION, Vec::new(), true).await?;
        } else {
            // Replaces the selection made above, as trusted input.
            self.command("Input.insertText", json!({"text": text}))
                .await?;
        }
        if submit {
            let submitted = self
                .call_on(node, SUBMIT_FUNCTION, Vec::new(), true)
                .await?;
            if submitted != Value::Bool(true) {
                self.key("Enter").await?;
            }
            self.settle().await;
        }
        Ok(())
    }

    async fn select(&self, node: i64, value: &str) -> Result<String, String> {
        let label = self
            .call_on(
                node,
                SELECT_FUNCTION,
                vec![Value::String(value.into())],
                true,
            )
            .await?;
        self.settle().await;
        Ok(label.as_str().unwrap_or_default().to_string())
    }

    async fn press(&self, node: Option<i64>, key: &str) -> Result<(), String> {
        if let Some(node) = node {
            self.call_on(node, FOCUS_FUNCTION, vec![Value::Bool(false)], true)
                .await?;
        }
        self.key(key).await?;
        self.settle().await;
        Ok(())
    }

    async fn text(&self, node: Option<i64>, max_chars: usize) -> Result<String, String> {
        let value = match node {
            Some(node) => {
                self.call_on(node, TEXT_FUNCTION, vec![json!(max_chars)], false)
                    .await?
            }
            None => {
                self.evaluate(&format!(
                    "(document.body ? document.body.innerText : '').slice(0, {max_chars})"
                ))
                .await?
            }
        };
        Ok(value.as_str().unwrap_or_default().to_string())
    }

    async fn screenshot(&self, node: Option<i64>) -> Result<Vec<u8>, String> {
        let mut params = json!({"format": "png"});
        if let Some(node) = node {
            self.call_on(node, SCROLL_FUNCTION, Vec::new(), false)
                .await?;
            let model = self
                .command("DOM.getBoxModel", json!({"backendNodeId": node}))
                .await
                .map_err(|_| "the element is not visible".to_string())?;
            let quad: Vec<f64> = model["model"]["border"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_f64)
                .collect();
            if quad.len() != 8 {
                return Err("the element is not visible".into());
            }
            let xs = [quad[0], quad[2], quad[4], quad[6]];
            let ys = [quad[1], quad[3], quad[5], quad[7]];
            let left = xs.iter().copied().fold(f64::INFINITY, f64::min).max(0.0);
            let top = ys.iter().copied().fold(f64::INFINITY, f64::min).max(0.0);
            let right = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let bottom = ys.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            if right - left < 1.0 || bottom - top < 1.0 {
                return Err("the element is not visible".into());
            }
            params["clip"] = json!({
                "x": left, "y": top, "width": right - left, "height": bottom - top, "scale": 1
            });
        }
        let shot = self.command("Page.captureScreenshot", params).await?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(shot["data"].as_str().unwrap_or_default())
            .map_err(|_| "browser screenshot was malformed".to_string())?;
        if bytes.is_empty() || bytes.len() > MAX_SCREENSHOT_BYTES {
            return Err("browser screenshot is empty or exceeds the output limit".into());
        }
        Ok(bytes)
    }

    async fn close(&self) {
        if let Some(mut browser) = self.browser.lock().await.take() {
            shutdown(&mut browser).await;
        }
        self.handler.abort();
    }
}
