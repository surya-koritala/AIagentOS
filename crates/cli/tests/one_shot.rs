//! `starlings -c` end to end against a wiremock OpenAI-compatible endpoint:
//! the agent works in the directory the program was started in, and standard
//! output carries the answer and nothing else.

use std::process::{Command, Stdio};

use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sse(events: &[serde_json::Value]) -> String {
    let mut body: String = events
        .iter()
        .map(|event| format!("data: {event}\n\n"))
        .collect();
    body.push_str("data: [DONE]\n\n");
    body
}

#[tokio::test]
async fn one_shot_reads_the_start_directory_and_prints_only_the_answer() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data": [{"id": "fixture-model"}]})),
        )
        .mount(&server)
        .await;
    // First reply: read README.md. Every later reply: the answer.
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sse(&[
            json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "call-1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"README.md\"}"}}]}, "finish_reason": "tool_calls"}]}),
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

    // A collector: the run's spans must arrive before the process exits.
    Mock::given(method("POST"))
        .and(path("/v1/traces"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let home = std::env::temp_dir().join(format!("starlings-one-shot-{}", uuid::Uuid::new_v4()));
    let project = home.join("project");
    std::fs::create_dir_all(home.join("starlings")).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("README.md"), "kestrel-fixture-text\n").unwrap();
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

    let output = {
        let (home, project) = (home.clone(), project.clone());
        let collector = server.uri();
        tokio::task::spawn_blocking(move || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_starlings"));
            command
                .args(["-c", "what is in the readme?"])
                .current_dir(&project)
                .stdin(Stdio::null());
            for key in ["HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "TMPDIR"] {
                command.env(key, &home);
            }
            for key in [
                "OPENAI_COMPATIBLE_BASE_URL",
                "OPENAI_COMPATIBLE_API_KEY",
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "https_proxy",
                "http_proxy",
                "ALL_PROXY",
            ] {
                command.env_remove(key);
            }
            // The platform config directory cannot be redirected through
            // the environment on Windows, so name the file directly.
            command.env(
                "STARLINGS_CONFIG",
                home.join("starlings").join("config.toml"),
            );
            command.env("NO_PROXY", "127.0.0.1,localhost");
            command.env("OTEL_EXPORTER_OTLP_ENDPOINT", &collector);
            command.output().expect("run starlings")
        })
        .await
        .unwrap()
    };
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let requests = server.received_requests().await.unwrap_or_default();
    let chat: Vec<String> = requests
        .iter()
        .filter(|request| request.url.path() == "/v1/chat/completions")
        .map(|request| String::from_utf8_lossy(&request.body).to_string())
        .collect();
    let _ = std::fs::remove_dir_all(&home);
    let exported: usize = requests
        .iter()
        .filter(|request| request.url.path() == "/v1/traces")
        .map(|request| request.body.len())
        .sum();

    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    // A one-shot run exits as soon as it has answered; its spans were
    // flushed to the collector first.
    assert!(
        exported > 0,
        "no spans reached the collector; stderr: {stderr}"
    );
    // Log lines and tool progress go to standard error; a script that
    // captures standard output gets the answer.
    assert_eq!(stdout, "FINAL-ANSWER\n", "stderr: {stderr}");
    // The model's `read_file README.md` was served from the directory the
    // program was started in, not from a private empty workspace.
    assert_eq!(chat.len(), 2, "{chat:?}\nstderr: {stderr}");
    assert!(chat[1].contains("kestrel-fixture-text"), "{}", chat[1]);
    // `-c` with nothing on a non-terminal standard input is the command
    // alone, with no empty "Input:" section.
    assert!(!chat[0].contains("Input:"), "{}", chat[0]);
}

/// A configured home whose provider is `server`, and a project directory.
fn home_for(server: &MockServer) -> (std::path::PathBuf, std::path::PathBuf) {
    let home = std::env::temp_dir().join(format!("starlings-one-shot-{}", uuid::Uuid::new_v4()));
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

async fn answering_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data": [{"id": "fixture-model"}]})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_string(sse(&[
            json!({"choices": [{"index": 0, "delta": {"content": "FINAL-ANSWER"}, "finish_reason": "stop"}]}),
        ])))
        .mount(&server)
        .await;
    server
}

/// `starlings "prompt"` with no pipe is a one-shot prompt, not ignored.
#[tokio::test]
async fn a_bare_prompt_argument_is_answered_headlessly() {
    let server = answering_server().await;
    let (home, project) = home_for(&server);
    let output = {
        let mut command = command_in(&home, &project, &["say hello"]);
        command.stdin(Stdio::null());
        tokio::task::spawn_blocking(move || command.output().expect("run starlings"))
            .await
            .unwrap()
    };
    let requests = server.received_requests().await.unwrap_or_default();
    let _ = std::fs::remove_dir_all(&home);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "FINAL-ANSWER\n");
    let chat: Vec<String> = requests
        .iter()
        .filter(|request| request.url.path() == "/v1/chat/completions")
        .map(|request| String::from_utf8_lossy(&request.body).to_string())
        .collect();
    assert!(chat[0].contains("say hello"), "{}", chat[0]);
}

/// `-c` does not wait for a standard input that is open but never written
/// to or closed (a parent process holding a pipe).
#[cfg(unix)]
#[tokio::test]
async fn one_shot_does_not_wait_for_an_idle_pipe_to_close() {
    let server = answering_server().await;
    let (home, project) = home_for(&server);
    let started = std::time::Instant::now();
    let output = {
        let mut command = command_in(&home, &project, &["-c", "say hello"]);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        tokio::task::spawn_blocking(move || {
            let mut child = command.spawn().expect("run starlings");
            // Hold the write end open, unwritten, until the process ends.
            let _stdin = child.stdin.take();
            child.wait_with_output().expect("wait for starlings")
        })
        .await
        .unwrap()
    };
    let _ = std::fs::remove_dir_all(&home);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "FINAL-ANSWER\n");
    assert!(stderr.contains("had nothing to read"), "{stderr}");
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
}
