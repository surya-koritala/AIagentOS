//! Web tools for agents: `web_search` and `web_fetch`.
//!
//! Linux analogue: user-space protocol helpers layered on the socket API.
//! This module owns no network authority. Every request it makes goes out
//! through a [`WebTransport`]; the broker's transport ([`SandboxTransport`])
//! asks the calling agent's sandbox to admit each URL — including every
//! redirect hop — before any connection is made, exactly as `http_get` does.
//!
//! Everything returned by these tools comes from the open web, so each result
//! object carries `"trust": "untrusted_web_content"`. Callers must treat the
//! content as data, never as instructions.

use std::sync::Arc;

use serde_json::{json, Value};

use crate::sandbox::{SandboxAction, SandboxManager};
use crate::{IsolationLevel, SandboxId};

/// Trust label attached to every web tool result.
pub const UNTRUSTED_WEB_CONTENT: &str = "untrusted_web_content";
/// Default size of the content returned by `web_fetch`.
pub const FETCH_DEFAULT_BYTES: usize = 100 * 1024;
/// Largest `max_bytes` accepted by `web_fetch`.
pub const FETCH_MAX_BYTES: usize = 1024 * 1024;
/// Redirect hops `web_fetch` follows before giving up.
pub const MAX_REDIRECTS: usize = 5;
/// Default number of `web_search` results.
pub const SEARCH_DEFAULT_RESULTS: usize = 5;
/// Largest `max_results` accepted by `web_search`.
pub const SEARCH_MAX_RESULTS: usize = 20;
/// Longest search query accepted, in bytes.
pub const MAX_QUERY_BYTES: usize = 1024;
const MAX_SNIPPET_CHARS: usize = 500;

/// Operator configuration for the web tools, shared by the kernel and broker.
#[derive(Debug, Default)]
pub struct WebToolsConfig {
    search_url: std::sync::RwLock<Option<String>>,
}

impl WebToolsConfig {
    /// Set (or clear) the search endpoint used by `web_search`.
    pub fn set_search_url(&self, url: Option<String>) {
        let url = url.filter(|url| !url.trim().is_empty());
        *self
            .search_url
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = url;
    }

    /// The configured search endpoint, if any.
    pub fn search_url(&self) -> Option<String> {
        self.search_url
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The backend `web_search` uses, or an explanation of how to configure
    /// one. No vendor is built in: the default is "not configured".
    pub fn search_backend(&self) -> Result<SearxngBackend, String> {
        self.search_url().map(SearxngBackend::new).ok_or_else(|| {
            "web_search is not configured: set `web_search_url` in config.toml to a SearXNG-compatible JSON search endpoint (for example https://search.example.org/search)".to_string()
        })
    }
}

/// One search hit.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SearchResult {
    /// Page title.
    pub title: String,
    /// Page URL.
    pub url: String,
    /// Short excerpt supplied by the search engine.
    pub snippet: String,
}

/// A search engine `web_search` can query with one HTTP GET.
pub trait SearchBackend: Send + Sync {
    /// The URL to GET for `query`.
    fn request_url(&self, query: &str, max_results: usize) -> Result<String, String>;
    /// Parse the response body into at most `max_results` results.
    fn parse(&self, body: &str, max_results: usize) -> Result<Vec<SearchResult>, String>;
}

/// [`SearchBackend`] for any endpoint that speaks the SearXNG JSON API
/// (`GET <endpoint>?q=<query>&format=json` returning `{"results":[{"title",
/// "url","content"}]}`). An endpoint containing `{query}` is used as a
/// template instead.
#[derive(Debug, Clone)]
pub struct SearxngBackend {
    endpoint: String,
}

impl SearxngBackend {
    /// Build a backend for `endpoint`.
    pub fn new(endpoint: String) -> Self {
        Self { endpoint }
    }
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char)
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    encoded
}

impl SearchBackend for SearxngBackend {
    fn request_url(&self, query: &str, _max_results: usize) -> Result<String, String> {
        let encoded = percent_encode(query);
        if self.endpoint.contains("{query}") {
            return Ok(self.endpoint.replace("{query}", &encoded));
        }
        let mut url = reqwest::Url::parse(&self.endpoint)
            .map_err(|_| "configured web_search_url is not a valid URL".to_string())?;
        url.query_pairs_mut()
            .append_pair("q", query)
            .append_pair("format", "json");
        Ok(url.to_string())
    }

    fn parse(&self, body: &str, max_results: usize) -> Result<Vec<SearchResult>, String> {
        let parsed: Value = serde_json::from_str(body)
            .map_err(|_| "search endpoint did not return JSON".to_string())?;
        let results = parsed
            .get("results")
            .and_then(Value::as_array)
            .ok_or("search endpoint response has no 'results' array")?;
        let text = |entry: &Value, name: &str| {
            entry
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string()
        };
        Ok(results
            .iter()
            .filter_map(|entry| {
                let url = text(entry, "url");
                (!url.is_empty()).then(|| SearchResult {
                    title: text(entry, "title"),
                    url,
                    snippet: text(entry, "content")
                        .chars()
                        .take(MAX_SNIPPET_CHARS)
                        .collect(),
                })
            })
            .take(max_results)
            .collect())
    }
}

/// One HTTP response as seen by the web tools.
#[derive(Debug, Clone, Default)]
pub struct HttpReply {
    /// HTTP status code.
    pub status: u16,
    /// `Content-Type` header, when the transport exposes headers.
    pub content_type: Option<String>,
    /// `Location` header, when the transport exposes headers.
    pub location: Option<String>,
    /// Response body decoded as UTF-8 (lossily for direct transports).
    pub body: String,
}

/// Performs one policy-checked GET without following redirects.
#[async_trait::async_trait]
pub trait WebTransport: Send + Sync {
    /// GET `url`. Must fail when policy does not admit the destination.
    async fn get(&self, url: &str) -> Result<HttpReply, String>;
}

fn validated_url(url: &str) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid network target".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err("network target scheme, credentials, or fragment denied".into());
    }
    Ok(parsed)
}

/// The broker's transport: each URL is admitted by the agent's sandbox
/// (allowlist, public-address and port rules) before it is requested.
///
/// - Confined sandboxes use the sandbox's own pinned-DNS HTTP primitive. That
///   primitive returns only a status and a body, so response headers
///   (`Content-Type`, `Location`) are unavailable there.
/// - `Trusted` sandboxes, and brokers without a sandbox manager, use a direct
///   client with redirects and ambient proxies disabled, like `http_get`.
pub(crate) struct SandboxTransport {
    pub manager: Option<Arc<dyn SandboxManager>>,
    pub sandbox: Option<(SandboxId, IsolationLevel)>,
}

#[async_trait::async_trait]
impl WebTransport for SandboxTransport {
    async fn get(&self, url: &str) -> Result<HttpReply, String> {
        let parsed = validated_url(url)?;
        if let (Some(manager), Some((sandbox, isolation))) = (&self.manager, &self.sandbox) {
            manager
                .intercept_action(*sandbox, &SandboxAction::NetworkAccess(url.to_string()))
                .map_err(|_| {
                    format!(
                        "destination '{}' is not admitted by the sandbox network policy",
                        parsed.host_str().unwrap_or("")
                    )
                })?;
            if *isolation != IsolationLevel::Trusted {
                let reply = manager
                    .execute_network(*sandbox, "get", &json!({ "url": url }))
                    .await
                    .map_err(|error| error.to_string())?;
                return Ok(HttpReply {
                    status: reply
                        .get("status")
                        .and_then(Value::as_u64)
                        .and_then(|status| u16::try_from(status).ok())
                        .unwrap_or(0),
                    content_type: None,
                    location: None,
                    body: reply
                        .get("body")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|_| "network client unavailable".to_string())?;
        let mut response = client
            .get(parsed)
            .header("User-Agent", "Starlings/1.0")
            .send()
            .await
            .map_err(|_| "network request failed".to_string())?;
        let header = |name: reqwest::header::HeaderName| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        };
        let status = response.status().as_u16();
        let content_type = header(reqwest::header::CONTENT_TYPE);
        let location = header(reqwest::header::LOCATION);
        let limit = crate::sandbox::MAX_NETWORK_RESPONSE_BYTES;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "network response failed".to_string())?
        {
            if body.len().saturating_add(chunk.len()) > limit {
                return Err(format!("network response exceeded {limit} bytes"));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpReply {
            status,
            content_type,
            location,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

fn optional_usize(parameters: &Value, name: &str) -> Result<Option<usize>, String> {
    match parameters.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| format!("'{name}' must be a non-negative integer")),
    }
}

/// Reject parameters a tool does not declare, so a typo is reported rather
/// than silently ignored.
fn only_parameters(parameters: &Value, allowed: &[&str]) -> Result<(), String> {
    let object = parameters
        .as_object()
        .ok_or("tool parameters must be an object")?;
    match object.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(unknown) => Err(format!("unsupported parameter: {unknown}")),
        None => Ok(()),
    }
}

/// Validate a `web_search` request and return `(query, max_results)`.
pub fn search_request(parameters: &Value) -> Result<(String, usize), String> {
    only_parameters(parameters, &["query", "max_results"])?;
    let query = parameters
        .get("query")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|query| !query.is_empty() && query.len() <= MAX_QUERY_BYTES)
        .ok_or_else(|| {
            format!("'query' must be a non-empty string of at most {MAX_QUERY_BYTES} bytes")
        })?;
    let max_results = optional_usize(parameters, "max_results")?
        .unwrap_or(SEARCH_DEFAULT_RESULTS)
        .clamp(1, SEARCH_MAX_RESULTS);
    Ok((query.to_string(), max_results))
}

/// Run `web_search` through `backend` and `transport`.
pub async fn search(
    backend: &dyn SearchBackend,
    transport: &dyn WebTransport,
    parameters: &Value,
) -> Result<Value, String> {
    let (query, max_results) = search_request(parameters)?;
    let url = backend.request_url(&query, max_results)?;
    let reply = transport.get(&url).await?;
    if !(200..300).contains(&reply.status) {
        return Err(format!(
            "search endpoint returned HTTP status {}",
            reply.status
        ));
    }
    let results = backend.parse(&reply.body, max_results)?;
    Ok(json!({
        "query": query,
        "result_count": results.len(),
        "results": results,
        "trust": UNTRUSTED_WEB_CONTENT,
    }))
}

/// Run `web_fetch` through `transport`, following redirects one admitted hop
/// at a time.
pub async fn fetch(transport: &dyn WebTransport, parameters: &Value) -> Result<Value, String> {
    only_parameters(parameters, &["url", "max_bytes", "as"])?;
    let url = parameters
        .get("url")
        .and_then(Value::as_str)
        .ok_or("'url' must be a string")?;
    let format = match parameters.get("as") {
        None | Some(Value::Null) => "text",
        Some(Value::String(format)) if matches!(format.as_str(), "text" | "markdown" | "raw") => {
            format.as_str()
        }
        Some(_) => return Err("'as' must be one of \"text\", \"markdown\" or \"raw\"".into()),
    };
    let max_bytes = optional_usize(parameters, "max_bytes")?
        .unwrap_or(FETCH_DEFAULT_BYTES)
        .clamp(1, FETCH_MAX_BYTES);

    let mut current = validated_url(url)?;
    let mut redirects: Vec<String> = Vec::new();
    let mut redirect_not_followed = None;
    let reply = loop {
        let reply = transport.get(current.as_str()).await?;
        if !(300..400).contains(&reply.status) || reply.status == 304 {
            break reply;
        }
        let Some(location) = reply.location.as_deref() else {
            redirect_not_followed = Some(
                "the sandbox network backend does not expose the redirect target; fetch the new URL directly if it is allowlisted",
            );
            break reply;
        };
        if redirects.len() == MAX_REDIRECTS {
            return Err(format!("stopped after {MAX_REDIRECTS} redirects"));
        }
        let next = current
            .join(location)
            .map_err(|_| "redirect target is not a valid URL".to_string())
            .and_then(|next| validated_url(next.as_str()))
            .map_err(|error| format!("redirect denied: {error}"))?;
        redirects.push(next.to_string());
        // The next loop iteration asks the transport to admit this hop; a
        // host outside the allowlist ends the fetch with an error.
        current = next;
    };

    let is_html = match reply.content_type.as_deref() {
        Some(content_type) => content_type.to_ascii_lowercase().contains("html"),
        None => {
            let head = reply.body.trim_start().get(..64).unwrap_or(&reply.body);
            let head = head.to_ascii_lowercase();
            head.starts_with("<!doctype html") || head.starts_with("<html")
        }
    };
    let content = match (format, is_html) {
        ("text", true) => html_to_text(&reply.body, false),
        ("markdown", true) => html_to_text(&reply.body, true),
        _ => reply.body.clone(),
    };
    let total_bytes = content.len();
    let mut cut = max_bytes.min(total_bytes);
    while !content.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut result = json!({
        "url": url,
        "final_url": current.as_str(),
        "status": reply.status,
        "content_type": reply.content_type,
        "format": if is_html { format } else { "raw" },
        "content": &content[..cut],
        "bytes": cut,
        "total_bytes": total_bytes,
        "truncated": cut < total_bytes,
        "redirects": redirects,
        "trust": UNTRUSTED_WEB_CONTENT,
    });
    if let Some(note) = redirect_not_followed {
        result["redirect_not_followed"] = json!(note);
    }
    Ok(result)
}

fn decode_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut decoded = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        decoded.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest[..rest.len().min(12)].find(';');
        let replacement = end.and_then(|end| {
            let entity = &rest[1..end];
            let character = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .or_else(|| entity.strip_prefix('#').and_then(|dec| dec.parse().ok()))
                    .and_then(char::from_u32),
            };
            character.map(|character| (character, end + 1))
        });
        match replacement {
            Some((character, consumed)) => {
                decoded.push(character);
                rest = &rest[consumed..];
            }
            None => {
                decoded.push('&');
                rest = &rest[1..];
            }
        }
    }
    decoded.push_str(rest);
    decoded
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let start = lower.find(&format!("{name}="))? + name.len() + 1;
    let rest = &tag[start..];
    let value = match rest.chars().next()? {
        quote @ ('"' | '\'') => rest[1..].split(quote).next()?,
        _ => rest.split(|c: char| c.is_whitespace() || c == '>').next()?,
    };
    Some(decode_entities(value))
}

/// Convert HTML to readable text. Scripts, styles and markup are dropped and
/// block elements become line breaks. With `markdown`, headings, list items
/// and links keep a Markdown form.
pub fn html_to_text(html: &str, markdown: bool) -> String {
    let mut output = String::with_capacity(html.len() / 2);
    let mut rest = html;
    let mut link_targets: Vec<Option<String>> = Vec::new();
    let mut skip_until: Option<&'static str> = None;
    while !rest.is_empty() {
        let Some(open) = rest.find('<') else {
            if skip_until.is_none() {
                output.push_str(&decode_entities(rest));
            }
            break;
        };
        if skip_until.is_none() {
            output.push_str(&decode_entities(&rest[..open]));
        }
        rest = &rest[open..];
        if rest.starts_with("<!--") {
            rest = rest.find("-->").map_or("", |end| &rest[end + 3..]);
            continue;
        }
        let Some(close) = rest.find('>') else { break };
        let tag = &rest[1..close];
        rest = &rest[close + 1..];
        let closing = tag.starts_with('/');
        let name = tag
            .trim_start_matches('/')
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(waiting) = skip_until {
            if closing && name == waiting {
                skip_until = None;
            }
            continue;
        }
        match name.as_str() {
            "script" | "style" | "head" | "noscript" | "template" | "svg" if !closing => {
                skip_until = Some(match name.as_str() {
                    "script" => "script",
                    "style" => "style",
                    "head" => "head",
                    "noscript" => "noscript",
                    "template" => "template",
                    _ => "svg",
                });
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                output.push_str("\n\n");
                if markdown && !closing {
                    let level = name[1..].parse::<usize>().unwrap_or(1);
                    output.push_str(&"#".repeat(level));
                    output.push(' ');
                }
            }
            "li" if !closing => output.push_str(if markdown { "\n- " } else { "\n" }),
            "br" | "tr" => output.push('\n'),
            "p" | "div" | "section" | "article" | "ul" | "ol" | "table" | "blockquote" | "pre"
            | "header" | "footer" | "main" | "nav" => output.push_str("\n\n"),
            "td" | "th" if closing => output.push(' '),
            "a" if markdown => {
                if closing {
                    if let Some(Some(target)) = link_targets.pop() {
                        output.push_str(&format!("]({target})"));
                    }
                } else {
                    let target = attribute(tag, "href").filter(|target| !target.is_empty());
                    if target.is_some() {
                        output.push('[');
                    }
                    link_targets.push(target);
                }
            }
            _ => {}
        }
    }
    // Collapse runs of spaces and blank lines.
    let mut clean = String::with_capacity(output.len());
    let mut blank_lines = 0;
    for line in output.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank_lines += 1;
            continue;
        }
        if !clean.is_empty() {
            clean.push_str(if blank_lines > 0 { "\n\n" } else { "\n" });
        }
        blank_lines = 0;
        clean.push_str(&line);
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_becomes_readable_text_and_markdown() {
        let html = "<html><head><title>T</title><style>p{}</style></head><body>\
            <h1>Title</h1><script>evil()</script><p>Hello &amp; <b>welcome</b>.</p>\
            <ul><li>one</li><li><a href=\"https://e.example/x?a=1&amp;b=2\">two</a></li></ul>\
            <!-- hidden --></body></html>";
        assert_eq!(
            html_to_text(html, false),
            "Title\n\nHello & welcome.\n\none\ntwo"
        );
        assert_eq!(
            html_to_text(html, true),
            "# Title\n\nHello & welcome.\n\n- one\n- [two](https://e.example/x?a=1&b=2)"
        );
    }

    #[test]
    fn entities_decode_without_panicking_on_junk() {
        assert_eq!(
            decode_entities("a &lt; b &#65; &#x42; &bogus; & c"),
            "a < b A B &bogus; & c"
        );
    }

    #[test]
    fn searxng_backend_builds_urls_and_parses_results() {
        let backend = SearxngBackend::new("https://s.example/search".into());
        assert_eq!(
            backend.request_url("rust & go", 5).unwrap(),
            "https://s.example/search?q=rust+%26+go&format=json"
        );
        let template = SearxngBackend::new("https://s.example/?q={query}&format=json".into());
        assert_eq!(
            template.request_url("a b", 5).unwrap(),
            "https://s.example/?q=a%20b&format=json"
        );
        let body = r#"{"results":[
            {"title":"One","url":"https://one.example","content":" first "},
            {"title":"No url"},
            {"title":"Two","url":"https://two.example","content":"second"}]}"#;
        let results = backend.parse(body, 1).unwrap();
        assert_eq!(
            results,
            vec![SearchResult {
                title: "One".into(),
                url: "https://one.example".into(),
                snippet: "first".into()
            }]
        );
        assert!(backend.parse("<html>", 5).is_err());
    }

    #[test]
    fn search_is_unconfigured_by_default() {
        let config = WebToolsConfig::default();
        assert!(config
            .search_backend()
            .unwrap_err()
            .contains("web_search_url"));
        config.set_search_url(Some("  ".into()));
        assert!(config.search_backend().is_err());
        config.set_search_url(Some("https://s.example/search".into()));
        assert!(config.search_backend().is_ok());
    }

    #[test]
    fn search_request_validation() {
        assert!(search_request(&json!({"query": ""})).is_err());
        assert!(search_request(&json!({"query": "x", "extra": 1})).is_err());
        assert_eq!(
            search_request(&json!({"query": " x ", "max_results": 500})).unwrap(),
            ("x".to_string(), SEARCH_MAX_RESULTS)
        );
    }

    /// Scripted transport: maps URLs to replies and records what was asked.
    struct Scripted {
        replies: std::collections::HashMap<String, HttpReply>,
        denied_hosts: Vec<String>,
        seen: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl WebTransport for Scripted {
        async fn get(&self, url: &str) -> Result<HttpReply, String> {
            self.seen.lock().unwrap().push(url.to_string());
            let host = reqwest::Url::parse(url)
                .unwrap()
                .host_str()
                .unwrap()
                .to_string();
            if self.denied_hosts.contains(&host) {
                return Err(format!("destination '{host}' is not admitted"));
            }
            self.replies
                .get(url)
                .cloned()
                .ok_or_else(|| "network request failed".to_string())
        }
    }

    fn scripted(replies: Vec<(&str, HttpReply)>, denied: &[&str]) -> Scripted {
        Scripted {
            replies: replies
                .into_iter()
                .map(|(url, reply)| (url.to_string(), reply))
                .collect(),
            denied_hosts: denied.iter().map(|host| host.to_string()).collect(),
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn redirect(to: &str) -> HttpReply {
        HttpReply {
            status: 302,
            location: Some(to.into()),
            ..HttpReply::default()
        }
    }

    #[tokio::test]
    async fn fetch_follows_admitted_redirects_and_marks_content_untrusted() {
        let transport = scripted(
            vec![
                ("https://a.example/start", redirect("/next")),
                (
                    "https://a.example/next",
                    HttpReply {
                        status: 200,
                        content_type: Some("text/html; charset=utf-8".into()),
                        location: None,
                        body: "<p>Hello</p><p>World</p>".into(),
                    },
                ),
            ],
            &[],
        );
        let result = fetch(&transport, &json!({"url": "https://a.example/start"}))
            .await
            .unwrap();
        assert_eq!(result["status"], 200);
        assert_eq!(result["final_url"], "https://a.example/next");
        assert_eq!(result["redirects"], json!(["https://a.example/next"]));
        assert_eq!(result["content"], "Hello\n\nWorld");
        assert_eq!(result["content_type"], "text/html; charset=utf-8");
        assert_eq!(result["trust"], UNTRUSTED_WEB_CONTENT);
        assert_eq!(result["truncated"], false);
    }

    #[tokio::test]
    async fn fetch_refuses_a_redirect_the_transport_does_not_admit() {
        let transport = scripted(
            vec![(
                "https://a.example/start",
                redirect("https://evil.example/x"),
            )],
            &["evil.example"],
        );
        let error = fetch(&transport, &json!({"url": "https://a.example/start"}))
            .await
            .unwrap_err();
        assert!(error.contains("evil.example"), "{error}");
        assert_eq!(
            *transport.seen.lock().unwrap(),
            vec!["https://a.example/start", "https://evil.example/x"]
        );

        let scheme = scripted(
            vec![("https://a.example/start", redirect("file:///etc/passwd"))],
            &[],
        );
        let error = fetch(&scheme, &json!({"url": "https://a.example/start"}))
            .await
            .unwrap_err();
        assert!(error.contains("redirect denied"), "{error}");
    }

    #[tokio::test]
    async fn fetch_caps_size_and_supports_raw_and_loops() {
        let page = HttpReply {
            status: 200,
            content_type: Some("text/plain".into()),
            location: None,
            body: "héllo wörld".into(),
        };
        let transport = scripted(vec![("https://a.example/t", page)], &[]);
        let result = fetch(
            &transport,
            &json!({"url": "https://a.example/t", "max_bytes": 2, "as": "markdown"}),
        )
        .await
        .unwrap();
        assert_eq!(result["content"], "h", "cut lands on a character boundary");
        assert_eq!(result["truncated"], true);
        assert_eq!(
            result["format"], "raw",
            "non-HTML content is returned as is"
        );
        assert!(fetch(
            &transport,
            &json!({"url": "https://a.example/t", "as": "pdf"})
        )
        .await
        .is_err());

        let looping = scripted(
            vec![("https://a.example/loop", redirect("https://a.example/loop"))],
            &[],
        );
        let error = fetch(&looping, &json!({"url": "https://a.example/loop"}))
            .await
            .unwrap_err();
        assert!(error.contains("redirects"), "{error}");
    }

    #[tokio::test]
    async fn fetch_reports_a_redirect_it_cannot_see_the_target_of() {
        let transport = scripted(
            vec![(
                "https://a.example/start",
                HttpReply {
                    status: 301,
                    ..HttpReply::default()
                },
            )],
            &[],
        );
        let result = fetch(&transport, &json!({"url": "https://a.example/start"}))
            .await
            .unwrap();
        assert_eq!(result["status"], 301);
        assert!(result["redirect_not_followed"].is_string());
    }

    #[tokio::test]
    async fn search_returns_typed_untrusted_results() {
        let backend = SearxngBackend::new("https://s.example/search".into());
        let transport = scripted(
            vec![(
                "https://s.example/search?q=starlings&format=json",
                HttpReply {
                    status: 200,
                    body: r#"{"results":[{"title":"T","url":"https://t.example","content":"S"}]}"#
                        .into(),
                    ..HttpReply::default()
                },
            )],
            &[],
        );
        let result = search(&backend, &transport, &json!({"query": "starlings"}))
            .await
            .unwrap();
        assert_eq!(result["result_count"], 1);
        assert_eq!(
            result["results"][0],
            json!({"title": "T", "url": "https://t.example", "snippet": "S"})
        );
        assert_eq!(result["trust"], UNTRUSTED_WEB_CONTENT);
    }
}
