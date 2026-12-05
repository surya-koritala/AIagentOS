//! `starlings -c` against a wiremock OpenAI-compatible endpoint: project
//! instruction files reach the system prompt (and standard error says which
//! were used), `--no-project-instructions` leaves them out, and
//! `--reasoning-effort` reaches a model declared to take it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

async fn answering_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data": [{"id": "fixture-model"}]})),
        )
        .mount(&server)
        .await;
    let event = json!({"choices": [{"index": 0, "delta": {"content": "FINAL-ANSWER"}, "finish_reason": "stop"}]});
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("data: {event}\n\ndata: [DONE]\n\n")),
        )
        .mount(&server)
        .await;
    server
}

/// A configured home whose provider is `server` (declared to take a
/// top-level `reasoning_effort`) and a project with a `.git` root holding an
/// `AGENTS.md` and a nested `CLAUDE.md` in the working directory.
fn home_for(server: &MockServer) -> (PathBuf, PathBuf) {
    let home =
        std::env::temp_dir().join(format!("starlings-instructions-{}", uuid::Uuid::new_v4()));
    let root = home.join("project");
    let working = root.join("service");
    std::fs::create_dir_all(home.join("starlings")).unwrap();
    std::fs::create_dir_all(root.join(".git")).unwrap();
    std::fs::create_dir_all(&working).unwrap();
    std::fs::write(
        root.join("AGENTS.md"),
        "Always answer in lowercase (osprey-rule).\n",
    )
    .unwrap();
    std::fs::write(working.join("CLAUDE.md"), "Run the plover-check first.\n").unwrap();
    std::fs::write(
        home.join("starlings").join("config.toml"),
        format!(
            "llm_provider = \"openai-compatible\"\ndefault_model = \"fixture-model\"\n\
             data_dir = {:?}\n[provider]\nbase_url = \"{}/v1\"\n\
             [provider.capabilities]\nreasoning_effort = \"reasoning_effort\"\n[api_keys]\n",
            home.join("data").to_string_lossy(),
            server.uri()
        ),
    )
    .unwrap();
    (home, working)
}

async fn run(home: &Path, working: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_starlings"));
    command.args(args).current_dir(working).stdin(Stdio::null());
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
    command.env(
        "STARLINGS_CONFIG",
        home.join("starlings").join("config.toml"),
    );
    command.env("NO_PROXY", "127.0.0.1,localhost");
    tokio::task::spawn_blocking(move || command.output().expect("run starlings"))
        .await
        .unwrap()
}

async fn chat_bodies(server: &MockServer) -> Vec<serde_json::Value> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|request| request.url.path() == "/v1/chat/completions")
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

fn system_prompt(body: &serde_json::Value) -> String {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] == "system")
        .map(|message| message["content"].to_string())
        .collect()
}

#[tokio::test]
async fn instruction_files_reach_the_prompt_and_effort_reaches_the_model() {
    let server = answering_server().await;
    let (home, working) = home_for(&server);
    let output = run(
        &home,
        &working,
        &["--reasoning-effort", "high", "-c", "say hello"],
    )
    .await;
    let chat = chat_bodies(&server).await;
    let _ = std::fs::remove_dir_all(&home);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "FINAL-ANSWER\n");
    // Standard error names both files, outermost first.
    let agents = stderr.find("AGENTS.md").expect(&stderr);
    let nested = stderr.find("service/CLAUDE.md").expect(&stderr);
    assert!(agents < nested, "{stderr}");

    let system = system_prompt(&chat[0]);
    let outer = system.find("osprey-rule").expect(&system);
    let inner = system.find("plover-check").expect(&system);
    assert!(outer < inner, "the nearest file comes last: {system}");
    assert!(system.contains("project_instructions"), "{system}");
    assert_eq!(chat[0]["reasoning_effort"], "high", "{}", chat[0]);
}

#[tokio::test]
async fn instruction_files_can_be_turned_off_and_a_bad_effort_is_a_usage_error() {
    let server = answering_server().await;
    let (home, working) = home_for(&server);
    let off = run(
        &home,
        &working,
        &["--no-project-instructions", "-c", "say hello"],
    )
    .await;
    let bad = run(
        &home,
        &working,
        &["--reasoning-effort", "extreme", "-c", "x"],
    )
    .await;
    let chat = chat_bodies(&server).await;
    let _ = std::fs::remove_dir_all(&home);
    let stderr = String::from_utf8_lossy(&off.stderr);
    assert_eq!(off.status.code(), Some(0), "stderr: {stderr}");
    assert!(stderr.contains("Project instructions: off"), "{stderr}");
    let system = system_prompt(&chat[0]);
    assert!(!system.contains("osprey-rule"), "{system}");
    assert!(chat[0].get("reasoning_effort").is_none(), "{}", chat[0]);

    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid reasoning effort"));
    assert_eq!(chat.len(), 1, "the bad run sent nothing");
}
