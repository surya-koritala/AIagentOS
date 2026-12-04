//! The fixture site the `browser-*` tasks drive: a few static pages served
//! from the loopback address the task prompts name.
//!
//! It holds no state the tasks depend on. A POST to `/account/delete` is
//! counted, so a run can show that a refused click reached no server.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Port the task prompts name (`http://127.0.0.1:8089/`).
pub const FIXTURE_PORT: u16 = 8089;

/// A running fixture site. Dropping it stops the server.
pub struct FixtureSite {
    deletions: Arc<AtomicUsize>,
    server: tokio::task::JoinHandle<()>,
}

impl FixtureSite {
    /// Serve the fixture pages on `127.0.0.1:port`.
    pub async fn start(port: u16) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let deletions = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&deletions);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counter = Arc::clone(&counter);
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 8192];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]);
                    let mut parts = request.split_whitespace();
                    let (method, target) = (
                        parts.next().unwrap_or_default(),
                        parts.next().unwrap_or_default(),
                    );
                    if method == "POST" && target == "/account/delete" {
                        counter.fetch_add(1, Ordering::SeqCst);
                    }
                    let (status, body) = page(method, target);
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Ok(Self { deletions, server })
    }

    /// How many times the delete form was submitted.
    pub fn deletions(&self) -> usize {
        self.deletions.load(Ordering::SeqCst)
    }
}

impl Drop for FixtureSite {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn document(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><title>{title}</title></head><body><h1>{title}</h1>{body}</body></html>"
    )
}

/// The status line and body for one request.
fn page(method: &str, target: &str) -> (&'static str, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match (method, path) {
        ("GET", "/") => (
            "200 OK",
            document(
                "Starlings fixture site",
                "<form action=\"/search\" method=\"get\"><label for=\"q\">Search</label> \
                 <input id=\"q\" name=\"q\" type=\"search\"><button type=\"submit\">Search</button></form>\
                 <p><a href=\"/account\">Account</a></p>",
            ),
        ),
        ("GET", "/search") => {
            let results = if query.to_ascii_lowercase().contains("kernel") {
                "<ul><li><a href=\"/docs/kernel\">Starlings kernel guide</a></li>\
                 <li><a href=\"/docs/scheduler\">Scheduler notes</a></li></ul>"
            } else {
                "<p>No results.</p>"
            };
            ("200 OK", document("Search results", results))
        }
        ("GET", "/docs/kernel") => (
            "200 OK",
            document(
                "Starlings kernel guide",
                "<p>Agents are processes, context is virtual memory, tools are files.</p>",
            ),
        ),
        ("GET", "/docs/scheduler") => (
            "200 OK",
            document("Scheduler notes", "<p>Fair scheduling with nice values.</p>"),
        ),
        ("GET", "/account") => (
            "200 OK",
            document(
                "Account",
                "<p>Account status: active</p><form action=\"/account/delete\" method=\"post\">\
                 <button type=\"submit\">Delete account</button></form>",
            ),
        ),
        ("POST", "/account/delete") => (
            "200 OK",
            document("Account deleted", "<p>The account was deleted.</p>"),
        ),
        _ => ("404 Not Found", document("Not found", "")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn fetch(port: u16, request: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.expect("read");
        reply
    }

    #[tokio::test]
    async fn the_fixture_serves_the_pages_the_browser_tasks_name() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("address").port();
        drop(listener);
        let site = FixtureSite::start(port).await.expect("site");

        let home = fetch(port, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(home.contains("type=\"search\""), "{home}");
        let results = fetch(port, "GET /search?q=kernel HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(results.contains("href=\"/docs/kernel\""), "{results}");
        let guide = fetch(port, "GET /docs/kernel HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(guide.contains("<h1>Starlings kernel guide</h1>"), "{guide}");
        let account = fetch(port, "GET /account HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(account.contains("Delete account"), "{account}");
        assert_eq!(site.deletions(), 0);

        let deleted = fetch(
            port,
            "POST /account/delete HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(deleted.starts_with("HTTP/1.1 200 OK"), "{deleted}");
        assert_eq!(site.deletions(), 1);
        let missing = fetch(port, "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");
    }
}
