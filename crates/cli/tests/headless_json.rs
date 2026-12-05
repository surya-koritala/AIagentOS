//! `starlings --output json` end to end against a wiremock OpenAI-compatible
//! endpoint: standard output carries one JSON event per line (the typed turn
//! items, then a `result` line with the exit status) and nothing else.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SCHEMA: &str = "starlings.headless.v1";

fn sse(events: &[Value]) -> String {
    let mut body: String = events
        .iter()
        .map(|event| format!("data: {event}\n\n"))
        .collect();
    body.push_str("data: [DONE]\n\n");
    body
}

async fn server_with_models() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data": [{"id": "fixture-model"}]})),
        )
        .mount(&server)
        .await;
    server
}

/// A configured home whose provider is `server`, and a project directory.
fn home_for(server: &MockServer) -> (std::path::PathBuf, std::path::PathBuf) {
    let home = std::env::temp_dir().join(format!("starlings-json-{}", uuid::Uuid::new_v4()));
    let project = home.join("project");
    std::fs::create_dir_all(home.join("starlings")).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        home.join("starlings").join("config.toml"),
        format!(
            "llm_provider = \"openai-compatible\"\ndefault_model = \"fixture-model\"\n\
             data_dir = {:?}\n[provider]\nbase_url = \"{}/v1\"\n[api_keys]\n",
            home.join("data").to_string_lossy(),
            server.uri()
        ),
    )
    .unwrap();
    (home, project)
}

fn command_in(home: &std::path::Path, project: &std::path::Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_starlings"));
    command.args(args).current_dir(project);
    for key in ["HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "TMPDIR"] {
        command.env(key, home);
    }
    for key in [
        "OPENAI_COMPATIBLE_BASE_URL",
        "OPENAI_COMPATIBLE_API_KEY",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "https_proxy",
        "http_proxy",
        "ALL_PROXY",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
    ] {
        command.env_remove(key);
    }
    // The platform config directory cannot be redirected through the
    // environment on Windows or macOS, so name the file directly.
    command.env(
        "STARLINGS_CONFIG",
        home.join("starlings").join("config.toml"),
    );
    command.env("NO_PROXY", "127.0.0.1,localhost");
    command
}

async fn run(mut command: Command, stdin: Option<&'static str>) -> Output {
    tokio::task::spawn_blocking(move || match stdin {
        None => command
            .stdin(Stdio::null())
            .output()
            .expect("run starlings"),
        Some(input) => {
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("run starlings");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(input.as_bytes())
                .expect("write stdin");
            child.wait_with_output().expect("wait for starlings")
        }
    })
    .await
    .unwrap()
}

/// Every line of standard output, parsed. Panics on a line that is not a
/// JSON object of the headless schema.
fn events(output: &Output) -> Vec<Value> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .map(|line| {
            let event: Value = serde_json::from_str(line)
                .unwrap_or_else(|error| panic!("not JSON ({error}): {line:?}\nstdout: {stdout}"));
            assert_eq!(event["schema"], SCHEMA, "{line}");
            event
        })
        .collect()
}

fn items<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["type"] == "item" && event["item"]["item"] == kind)
        .map(|event| &event["item"])
        .collect()
}

#[tokio::test]
async fn json_output_streams_tool_calls_their_errors_and_a_result() {
    let server = server_with_models().await;
    // First reply: read README.md and a file that does not exist. Every
    // later reply: the answer.
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sse(&[
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "id": "call-1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"README.md\"}"}},
                {"index": 1, "id": "call-2", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"missing.txt\"}"}}
            ]}, "finish_reason": "tool_calls"}]}),
        ])))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sse(&[
            json!({"choices": [{"index": 0, "delta": {"content": "FINAL-ANSWER"}, "finish_reason": "stop"}]}),
        ])))
        .mount(&server)
        .await;
    let (home, project) = home_for(&server);
    std::fs::write(project.join("README.md"), "kestrel-fixture-text\n").unwrap();
    let output = run(
        command_in(
            &home,
            &project,
            &["-c", "what is in the readme?", "--output", "json"],
        ),
        None,
    )
    .await;
    let _ = std::fs::remove_dir_all(&home);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    let events = events(&output);

    // Items first, in wire order, then exactly one result line.
    let (result, stream) = events.split_last().expect("at least one line");
    assert!(stream.iter().all(|event| event["type"] == "item"));
    let sequences: Vec<u64> = stream
        .iter()
        .map(|event| event["sequence"].as_u64().expect("a sequence"))
        .collect();
    assert_eq!(sequences, (0..stream.len() as u64).collect::<Vec<_>>());
    let thread = result["thread_id"].as_str().expect("thread id").to_string();
    assert!(stream.iter().all(|event| event["thread_id"] == thread));
    assert_eq!(stream[0]["item"]["item"], "turn_started");
    assert_eq!(stream.last().unwrap()["item"]["item"], "turn_completed");

    let started = items(stream, "tool_call_started");
    assert_eq!(started.len(), 2, "{events:#?}");
    assert!(started.iter().all(|item| item["name"] == "read_file"));
    let completed = items(stream, "tool_call_completed");
    assert_eq!(completed.len(), 2, "{events:#?}");
    let ok = completed
        .iter()
        .find(|item| item["call_id"] == "call-1")
        .expect("call-1 completed");
    assert_eq!(ok["decision"], "allowed");
    assert!(ok["error"].is_null(), "{ok}");
    // The missing file: the gate allowed the read, the tool failed it.
    let failed = completed
        .iter()
        .find(|item| item["call_id"] == "call-2")
        .expect("call-2 completed");
    assert_eq!(failed["decision"], "allowed");
    assert!(
        failed["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty()),
        "{failed}"
    );

    assert_eq!(result["type"], "result");
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["stop_reason"], "completed");
    assert_eq!(result["content"], "FINAL-ANSWER");
    assert_eq!(result["usage"]["tool_calls"], 2);
    assert!(result["usage"]["llm_requests"].as_u64().unwrap() >= 2);
    // Logs and progress stay on standard error.
    assert!(stderr.contains("read_file"), "{stderr}");
}

#[tokio::test]
async fn json_output_in_pipe_mode_reports_a_failed_turn_with_exit_status_1() {
    let server = server_with_models().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(json!({"error": {"message": "fixture rejects this request"}})),
        )
        .mount(&server)
        .await;
    let (home, project) = home_for(&server);
    let output = run(
        command_in(&home, &project, &["--output=json", "summarise"]),
        Some("piped fixture input\n"),
    )
    .await;
    let requests = server.received_requests().await.unwrap_or_default();
    let _ = std::fs::remove_dir_all(&home);
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    let chat: Vec<String> = requests
        .iter()
        .filter(|request| request.url.path() == "/v1/chat/completions")
        .map(|request| String::from_utf8_lossy(&request.body).to_string())
        .collect();
    assert!(
        chat.first()
            .is_some_and(|body| body.contains("piped fixture input")),
        "{chat:?}"
    );
    let events = events(&output);
    let result = events.last().expect("a result line");
    assert_eq!(result["type"], "result", "{events:#?}");
    assert_eq!(result["exit_code"], 1);
    assert_eq!(result["stop_reason"], "failed");
    assert!(
        result["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty()),
        "{result}"
    );
    assert!(!items(&events, "error").is_empty(), "{events:#?}");
}

#[tokio::test]
async fn json_output_without_a_prompt_or_with_an_unknown_format_is_a_usage_error() {
    let server = server_with_models().await;
    let (home, project) = home_for(&server);
    let unknown = run(
        command_in(&home, &project, &["-c", "x", "--output", "xml"]),
        None,
    )
    .await;
    let interactive = run(command_in(&home, &project, &["--output", "json"]), None).await;
    let _ = std::fs::remove_dir_all(&home);
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("`text` or `json`"));
    // Standard input is not a terminal here but holds nothing, so there is
    // no headless prompt; JSON output then ends with a result line too.
    assert_eq!(interactive.status.code(), Some(2));
    let events = events(&interactive);
    assert_eq!(events.len(), 1, "{events:#?}");
    assert_eq!(events[0]["type"], "result");
    assert_eq!(events[0]["exit_code"], 2);
}
