//! `starlings models` lists the configured provider's models and
//! capabilities without booting a kernel. Providers are wiremock servers.

use std::path::{Path, PathBuf};
use std::process::Output;

use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const STARLINGS: &str = env!("CARGO_BIN_EXE_starlings");

/// A disposable directory removed on drop.
struct IsolatedHome(PathBuf);

impl IsolatedHome {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("starlings-models-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("isolated home");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    /// Write a configuration file selecting `provider` with `extra` TOML.
    fn config(&self, provider: &str, extra: &str) -> PathBuf {
        let path = self.0.join("config.toml");
        let data_dir = self.0.join("data");
        std::fs::write(
            &path,
            format!(
                "llm_provider = \"{provider}\"\ndefault_model = \"Qwen/Qwen3.5-9B:linnet\"\n\
                 data_dir = {:?}\n[api_keys]\n{extra}",
                data_dir.to_string_lossy()
            ),
        )
        .expect("write config");
        path
    }
}

impl Drop for IsolatedHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn run(home: &Path, args: &[&str]) -> Output {
    let home = home.to_path_buf();
    let args: Vec<String> = args.iter().map(|argument| argument.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let mut command = std::process::Command::new(STARLINGS);
        command.args(&args);
        for key in [
            "HOME",
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            command.env(key, &home);
        }
        // A developer shell may export these; the fixture supplies its own.
        for key in [
            "GLYD_BASE_URL",
            "GLYD_API_KEY",
            "OPENAI_COMPATIBLE_BASE_URL",
            "OPENAI_COMPATIBLE_API_KEY",
        ] {
            command.env_remove(key);
        }
        command.output().expect("run starlings models")
    })
    .await
    .expect("join")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("UTF-8 stderr")
}

async fn glyd_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "data": [{"id": "Qwen/Qwen3.5-9B:linnet", "object": "model", "owned_by": "glyd",
                      "max_model_len": 4096}]
        })))
        .mount(&server)
        .await;
    server
}

#[tokio::test(flavor = "multi_thread")]
async fn models_lists_discovered_capabilities_as_json_and_as_a_table() {
    let server = glyd_server().await;
    let home = IsolatedHome::new();
    let config = home.config(
        "glyd",
        &format!("[provider]\nbase_url = \"{}/v1\"\n", server.uri()),
    );
    let config = config.to_str().unwrap();

    let output = run(home.path(), &["models", "--config", config, "--json"]).await;
    assert!(output.status.success(), "{}", stderr(&output));
    let listing: Value = serde_json::from_str(&stdout(&output)).expect("JSON listing");
    assert_eq!(listing["provider"], "glyd");
    assert_eq!(listing["configured_model"], "Qwen/Qwen3.5-9B:linnet");
    assert_eq!(listing["tool_tier"], "native");
    assert!(listing.get("discovery_error").is_none());
    let models = listing["models"].as_array().unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0]["id"], "Qwen/Qwen3.5-9B:linnet");
    assert_eq!(models[0]["context_window"], 4096);
    assert_eq!(models[0]["source"], "discovered");
    assert_eq!(models[0]["capabilities"]["tool_calls"], true);
    assert_eq!(models[0]["capabilities"]["json_schema_output"], true);

    let table = run(home.path(), &["models", "--config", config]).await;
    assert!(table.status.success(), "{}", stderr(&table));
    let text = stdout(&table);
    assert!(text.contains("Provider: Glyd (glyd)"), "{text}");
    assert!(text.contains("native tier"), "{text}");
    assert!(text.contains("* Qwen/Qwen3.5-9B:linnet"), "{text}");
    assert!(text.contains("4096"), "{text}");
    assert!(text.contains("discovered"), "{text}");

    // Listing models boots no kernel: no data directory, no database.
    assert!(!home.path().join("data").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn models_shows_configured_overrides_winning_over_discovery() {
    let server = glyd_server().await;
    let home = IsolatedHome::new();
    let config = home.config(
        "glyd",
        &format!(
            "[provider]\nbase_url = \"{}/v1\"\n[provider.capabilities]\ncontext_window = 2048\n\
             tool_calls = false\n",
            server.uri()
        ),
    );
    let output = run(
        home.path(),
        &["models", "--config", config.to_str().unwrap(), "--json"],
    )
    .await;
    assert!(output.status.success(), "{}", stderr(&output));
    let listing: Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(listing["models"][0]["context_window"], 2048);
    assert_eq!(listing["models"][0]["source"], "configured");
    assert_eq!(listing["models"][0]["capabilities"]["tool_calls"], false);
    assert_eq!(listing["tool_tier"], "json-schema");
}

#[tokio::test(flavor = "multi_thread")]
async fn models_falls_back_when_the_local_server_is_not_running() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let home = IsolatedHome::new();
    let config = home.config(
        "glyd",
        &format!("[provider]\nbase_url = \"http://127.0.0.1:{port}/v1\"\n"),
    );
    let config = config.to_str().unwrap();

    let output = run(home.path(), &["models", "--config", config, "--json"]).await;
    assert!(output.status.success(), "{}", stderr(&output));
    let listing: Value = serde_json::from_str(&stdout(&output)).unwrap();
    let error = listing["discovery_error"].as_str().unwrap();
    assert!(
        error.contains("the local Glyd server is not running"),
        "{error}"
    );
    assert!(error.contains("glyd serve"), "{error}");
    assert_eq!(listing["models"][0]["id"], "Qwen/Qwen3.5-9B:linnet");
    assert_eq!(listing["models"][0]["source"], "default");
    assert!(listing["models"][0].get("context_window").is_none());

    let table = stdout(&run(home.path(), &["models", "--config", config]).await);
    assert!(table.contains("Discovery failed"), "{table}");
}

#[tokio::test(flavor = "multi_thread")]
async fn models_reports_usage_and_configuration_errors_distinctly() {
    let home = IsolatedHome::new();

    let help = run(home.path(), &["models", "--help"]).await;
    assert!(help.status.success());
    assert!(stdout(&help).contains("starlings models"));

    let unknown_flag = run(home.path(), &["models", "--nope"]).await;
    assert_eq!(unknown_flag.status.code(), Some(2));
    assert!(stderr(&unknown_flag).contains("unrecognized argument"));

    let missing_value = run(home.path(), &["models", "--config"]).await;
    assert_eq!(missing_value.status.code(), Some(2));

    let config = home.config("no-such-provider", "");
    let unknown_provider = run(
        home.path(),
        &["models", "--config", config.to_str().unwrap()],
    )
    .await;
    assert_eq!(unknown_provider.status.code(), Some(1));
    assert!(stderr(&unknown_provider).contains("no provider could be configured"));

    let config = home.config("openai-compatible", "");
    let no_endpoint = run(
        home.path(),
        &["models", "--config", config.to_str().unwrap()],
    )
    .await;
    assert_eq!(no_endpoint.status.code(), Some(1));

    assert!(!home.path().join("data").exists());
}
