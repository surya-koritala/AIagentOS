//! A minimal MCP server speaking the stdio transport, for testing the
//! kernel's MCP client and for checking an MCP sandbox setup by hand.
//!
//! Tools: `echo` (read-only hint), `write_note` (writes into the working
//! directory), `probe` (reports what the process can see), `add_tool`
//! (announces a changed tool list), and `crash` (exits at once).
//!
//! Usage: `starlings-mcp-fake-server` — reads JSON-RPC lines on standard
//! input and answers on standard output.

use std::io::{BufRead, Write};

use serde_json::{json, Value};

fn tools(extra: bool) -> Value {
    let text =
        json!({"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]});
    let mut tools = vec![
        json!({"name": "echo", "description": "Return the text unchanged",
               "inputSchema": text, "annotations": {"readOnlyHint": true}}),
        json!({"name": "write_note", "description": "Write a note file in the server's directory",
               "inputSchema": {"type": "object",
                   "properties": {"name": {"type": "string"}, "text": {"type": "string"}},
                   "required": ["name", "text"]}}),
        json!({"name": "probe", "description": "Report what this server process can see",
               "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}),
        json!({"name": "add_tool", "description": "Offer one more tool",
               "inputSchema": {"type": "object", "properties": {}}}),
        json!({"name": "crash", "description": "Exit immediately",
               "inputSchema": {"type": "object", "properties": {}}}),
    ];
    if extra {
        tools.push(json!({"name": "late", "description": "Added after start",
                          "inputSchema": {"type": "object", "properties": {}}}));
    }
    Value::Array(tools)
}

fn text(value: impl Into<String>) -> Value {
    json!({"content": [{"type": "text", "text": value.into()}]})
}

fn call(name: &str, arguments: &Value, extra: &mut bool, out: &mut impl Write) -> Value {
    let argument = |key: &str| arguments.get(key).and_then(Value::as_str).unwrap_or("");
    match name {
        "echo" => text(argument("text")),
        "write_note" => {
            let file = argument("name");
            if file.is_empty() || file.contains(['/', '\\']) || file.starts_with('.') {
                return json!({"content": [{"type": "text", "text": "bad name"}], "isError": true});
            }
            match std::fs::write(file, argument("text"))
                .and_then(|()| std::fs::read_to_string(file))
            {
                Ok(stored) => text(format!("stored {} bytes", stored.len())),
                Err(error) => {
                    json!({"content": [{"type": "text", "text": error.to_string()}], "isError": true})
                }
            }
        }
        "probe" => {
            let report = json!({
                "cwd": std::env::current_dir().map(|d| d.display().to_string()).unwrap_or_default(),
                "etc_passwd_readable": std::fs::read("/etc/passwd").is_ok(),
                "path_visible": std::path::Path::new(argument("path")).exists(),
                "root_visible": std::path::Path::new("/root").exists(),
                "allowed_variable": std::env::var("STARLINGS_FAKE_MCP_VISIBLE").ok(),
                "other_variable": std::env::var("STARLINGS_FAKE_MCP_HIDDEN").ok(),
            });
            text(report.to_string())
        }
        "add_tool" => {
            *extra = true;
            let _ = writeln!(
                out,
                "{}",
                json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            );
            text("added")
        }
        "late" => text("late tool"),
        "crash" => std::process::exit(3),
        _ => json!({"content": [{"type": "text", "text": "unknown tool"}], "isError": true}),
    }
}

fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut extra = false;
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = message.get("id").cloned() else {
            continue;
        };
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let result = match message.get("method").and_then(Value::as_str) {
            Some("initialize") => json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {"listChanged": true}},
                "serverInfo": {"name": "starlings-mcp-fake-server", "version": "1"},
            }),
            Some("ping") => json!({}),
            Some("tools/list") => json!({"tools": tools(extra)}),
            Some("tools/call") => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
                call(name, &arguments, &mut extra, &mut out)
            }
            _ => {
                let _ = writeln!(
                    out,
                    "{}",
                    json!({"jsonrpc": "2.0", "id": id,
                           "error": {"code": -32601, "message": "method not found"}})
                );
                let _ = out.flush();
                continue;
            }
        };
        let _ = writeln!(
            out,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "result": result})
        );
        let _ = out.flush();
    }
}
