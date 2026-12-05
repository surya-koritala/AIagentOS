//! Core tool set, exercised through the kernel: every call below goes through
//! `ToolRegistry::authorize_and_acquire_call` (the syscall gate) and then the
//! resource broker, exactly as an agent's tool call does.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use kernel::agent_struct::CapabilitySet;
use kernel::mac::PolicyRule;
use kernel::resources::{ResourceBroker, ResourceResponse};
use kernel::syscall_gate::GateDenial;
use kernel::tools::ToolAuthorizationError;
use kernel::{AgentConfig, AgentKernelImpl, IsolationLevel, Priority, SandboxConfig};
use serde_json::{json, Value};

pub(crate) fn temp_workspace(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "starlings-core-tools-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    // Sandboxes compare canonical paths.
    dir.canonicalize().unwrap()
}

pub(crate) fn agent_config(
    name: &str,
    profile: &str,
    workspace: &Path,
    isolation: IsolationLevel,
) -> AgentConfig {
    AgentConfig {
        name: name.into(),
        task: "core tools".into(),
        llm_provider: "none".into(),
        permission_profile: profile.into(),
        priority: Priority::default(),
        sandbox_config: Some(SandboxConfig {
            workspace_dir: workspace.to_path_buf(),
            allowed_network_hosts: Some(Vec::new()),
            max_disk_usage_bytes: Some(16 * 1024 * 1024),
            max_memory_bytes: None,
            isolation_level: isolation,
            container_image: None,
        }),
    }
}

/// Run one tool call through the gate and the broker.
pub(crate) async fn call(
    kernel: &AgentKernelImpl,
    agent: uuid::Uuid,
    name: &str,
    arguments: Value,
) -> Result<ResourceResponse, ToolAuthorizationError> {
    let (prepared, _slot) = kernel
        .tool_registry
        .authorize_and_acquire_call(&kernel.syscall_gate, agent, name, &arguments)
        .await?;
    // A sandbox refusal reaches the model as a failed tool result, like any
    // other provider failure.
    Ok(
        match kernel.resource_broker.execute(prepared.request).await {
            Ok(response) => response,
            Err(error) => ResourceResponse {
                success: false,
                data: Value::Null,
                error: Some(error.to_string()),
            },
        },
    )
}

/// A tool call that must be admitted and succeed; returns its JSON result.
pub(crate) async fn ok(
    kernel: &AgentKernelImpl,
    agent: uuid::Uuid,
    name: &str,
    arguments: Value,
) -> Value {
    let response = call(kernel, agent, name, arguments)
        .await
        .unwrap_or_else(|error| panic!("{name} was denied by the gate: {error}"));
    assert!(response.success, "{name} failed: {:?}", response.error);
    response.data
}

/// A tool call that the gate admits but the provider fails; returns the error.
async fn failed(
    kernel: &AgentKernelImpl,
    agent: uuid::Uuid,
    name: &str,
    arguments: Value,
) -> String {
    let response = call(kernel, agent, name, arguments)
        .await
        .unwrap_or_else(|error| panic!("{name} was denied by the gate: {error}"));
    assert!(
        !response.success,
        "{name} unexpectedly succeeded: {}",
        response.data
    );
    response.error.unwrap_or_default()
}

async fn workspace_agent(profile: &str) -> (AgentKernelImpl, uuid::Uuid, PathBuf) {
    let kernel = AgentKernelImpl::new().unwrap();
    let workspace = temp_workspace("ws");
    let agent = kernel
        .create_agent_full(agent_config(
            "worker",
            profile,
            &workspace,
            IsolationLevel::Filesystem,
        ))
        .await
        .unwrap();
    (kernel, agent.id, workspace)
}

fn write(workspace: &Path, relative: &str, content: &str) {
    let path = workspace.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

#[tokio::test]
async fn read_file_pages_and_old_calls_are_unchanged() {
    let (kernel, agent, workspace) = workspace_agent("standard").await;
    write(&workspace, "notes.txt", "one\ntwo\nthree\nfour\nfive\n");

    let whole = ok(&kernel, agent, "read_file", json!({"path": "notes.txt"})).await;
    assert_eq!(whole, json!({"content": "one\ntwo\nthree\nfour\nfive\n"}));

    let page = ok(
        &kernel,
        agent,
        "read_file",
        json!({"path": "notes.txt", "offset": 2, "limit": 2, "line_numbers": true}),
    )
    .await;
    assert_eq!(page["content"], "     2\ttwo\n     3\tthree\n");
    assert_eq!(page["total_lines"], 5);
    assert_eq!(page["truncated"], true);
    assert_eq!(page["next_offset"], 4);

    let capped = ok(
        &kernel,
        agent,
        "read_file",
        json!({"path": "notes.txt", "max_bytes": 5}),
    )
    .await;
    assert_eq!(capped["content"], "one\n");
    assert_eq!(capped["truncated"], true);
    assert_eq!(capped["next_offset"], 2);
}

#[tokio::test]
async fn edit_file_returns_a_diff_and_refuses_ambiguous_edits() {
    let (kernel, agent, workspace) = workspace_agent("standard").await;
    write(&workspace, "a.txt", "red\ngreen\nred\n");

    let ambiguous = failed(
        &kernel,
        agent,
        "edit_file",
        json!({"path": "a.txt", "search": "red", "replace": "blue"}),
    )
    .await;
    assert!(ambiguous.contains("matches 2 times"), "{ambiguous}");
    let missing = failed(
        &kernel,
        agent,
        "edit_file",
        json!({"path": "a.txt", "search": "purple", "replace": "blue"}),
    )
    .await;
    assert!(missing.contains("was not found"), "{missing}");
    assert_eq!(
        std::fs::read_to_string(workspace.join("a.txt")).unwrap(),
        "red\ngreen\nred\n"
    );

    let edited = ok(
        &kernel,
        agent,
        "edit_file",
        json!({"path": "a.txt", "search": "green", "replace": "blue"}),
    )
    .await;
    assert_eq!(edited["replacements"], 1);
    assert!(edited["diff"].as_str().unwrap().contains("-green\n+blue\n"));
    let all = ok(
        &kernel,
        agent,
        "edit_file",
        json!({"path": "a.txt", "search": "red", "replace": "x", "replace_all": true}),
    )
    .await;
    assert_eq!(all["replacements"], 2);
    assert_eq!(
        std::fs::read_to_string(workspace.join("a.txt")).unwrap(),
        "x\nblue\nx\n"
    );
}

#[tokio::test]
async fn grep_and_glob_search_the_workspace_through_the_sandbox() {
    let (kernel, agent, workspace) = workspace_agent("read-only").await;
    write(
        &workspace,
        "src/main.rs",
        "fn main() {\n    println!(\"needle\");\n}\n",
    );
    write(&workspace, "src/lib.rs", "pub fn lib() {}\n");
    write(&workspace, "docs/readme.md", "A needle in the docs\n");
    write(&workspace, "target/debug/out.rs", "needle\n");

    let grep = ok(
        &kernel,
        agent,
        "grep",
        json!({"path": ".", "pattern": "needle"}),
    )
    .await;
    let hits: Vec<(String, u64)> = grep["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| {
            (
                hit["path"].as_str().unwrap().to_string(),
                hit["line"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        hits,
        vec![
            ("docs/readme.md".to_string(), 1),
            ("src/main.rs".to_string(), 2)
        ]
    );
    assert_eq!(grep["truncated"], false);

    let scoped = ok(
        &kernel,
        agent,
        "grep",
        json!({"path": "src", "pattern": "NEEDLE", "case_insensitive": true, "glob": "*.rs"}),
    )
    .await;
    assert_eq!(scoped["match_count"], 1);
    assert_eq!(scoped["matches"][0]["path"], "src/main.rs");

    let glob = ok(
        &kernel,
        agent,
        "glob",
        json!({"path": ".", "pattern": "**/*.rs"}),
    )
    .await;
    let mut files: Vec<&str> = glob["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["path"].as_str().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, vec!["src/lib.rs", "src/main.rs"]);
    assert!(
        glob["files"][0]["modified"].is_u64(),
        "modification time is reported"
    );

    // A found path can be passed straight back to read_file.
    let read = ok(&kernel, agent, "read_file", json!({"path": files[1]})).await;
    assert!(read["content"].as_str().unwrap().contains("needle"));
}

#[cfg(unix)]
#[tokio::test]
async fn searches_do_not_follow_symlinks_out_of_the_workspace() {
    let (kernel, agent, workspace) = workspace_agent("standard").await;
    let outside = temp_workspace("outside");
    write(&outside, "secret.txt", "needle outside\n");
    write(&workspace, "inside.txt", "needle inside\n");
    std::os::unix::fs::symlink(&outside, workspace.join("escape")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.txt"), workspace.join("link.txt")).unwrap();

    let grep = ok(
        &kernel,
        agent,
        "grep",
        json!({"path": ".", "pattern": "needle"}),
    )
    .await;
    assert_eq!(grep["match_count"], 1, "{grep}");
    assert_eq!(grep["matches"][0]["path"], "inside.txt");
    let glob = ok(
        &kernel,
        agent,
        "glob",
        json!({"path": ".", "pattern": "*.txt"}),
    )
    .await;
    assert_eq!(glob["total_matches"], 1, "{glob}");

    // Naming the symlink as the search root is refused, not followed.
    for name in ["grep", "glob"] {
        let response = call(
            &kernel,
            agent,
            name,
            json!({"path": "escape", "pattern": "needle"}),
        )
        .await
        .unwrap();
        assert!(
            !response.success,
            "{name} must not search through a symlink root"
        );
    }
}

#[tokio::test]
async fn apply_patch_changes_several_files_or_none() {
    let (kernel, agent, workspace) = workspace_agent("standard").await;
    write(&workspace, "a.txt", "alpha\n");
    write(&workspace, "b.txt", "beta\n");

    let applied = ok(
        &kernel,
        agent,
        "apply_patch",
        json!({"path": ".", "operations": [
            {"op": "update", "path": "a.txt", "hunks": [{"search": "alpha", "replace": "ALPHA"}]},
            {"op": "create", "path": "new/dir/c.txt", "content": "gamma\n"},
            {"op": "move", "path": "b.txt", "to": "moved.txt"}
        ]}),
    )
    .await;
    assert_eq!(applied["applied"], true);
    assert_eq!(
        std::fs::read_to_string(workspace.join("a.txt")).unwrap(),
        "ALPHA\n"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("new/dir/c.txt")).unwrap(),
        "gamma\n"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("moved.txt")).unwrap(),
        "beta\n"
    );
    assert!(!workspace.join("b.txt").exists());
    assert!(applied["diff"]
        .as_str()
        .unwrap()
        .contains("+++ b/new/dir/c.txt"));

    // One bad hunk: nothing in the patch is written.
    let error = failed(
        &kernel,
        agent,
        "apply_patch",
        json!({"path": ".", "operations": [
            {"op": "create", "path": "d.txt", "content": "delta\n"},
            {"op": "update", "path": "a.txt", "hunks": [{"search": "not there", "replace": "x"}]}
        ]}),
    )
    .await;
    assert!(error.contains("operation 2"), "{error}");
    assert!(!workspace.join("d.txt").exists());
    assert_eq!(
        std::fs::read_to_string(workspace.join("a.txt")).unwrap(),
        "ALPHA\n"
    );
}

#[tokio::test]
async fn apply_patch_rejects_deletes_and_points_to_delete_file() {
    let (kernel, agent, workspace) = workspace_agent("full-access").await;
    write(&workspace, "a.txt", "alpha\n");
    let error = failed(
        &kernel,
        agent,
        "apply_patch",
        json!({"path": ".", "operations": [{"op": "delete", "path": "a.txt"}]}),
    )
    .await;
    assert!(error.contains("delete_file"), "{error}");
    assert!(workspace.join("a.txt").exists());

    // delete_file itself still needs its own exact approval.
    let denied = call(&kernel, agent, "delete_file", json!({"path": "a.txt"})).await;
    assert!(
        matches!(
            denied,
            Err(ToolAuthorizationError::Denied(
                GateDenial::ApprovalRequired { .. }
            ))
        ),
        "{denied:?}"
    );
}

#[tokio::test]
async fn mac_path_rules_apply_below_the_authorized_root() {
    let (kernel, agent, workspace) = workspace_agent("standard").await;
    write(&workspace, "open.txt", "needle\n");
    write(&workspace, "secrets/key.txt", "needle\n");
    kernel
        .syscall_gate
        .load_mac_policy(vec![
            PolicyRule {
                subject: "*".into(),
                action: "read".into(),
                object: "secrets/**".into(),
                decision: "deny".into(),
            },
            PolicyRule {
                subject: "*".into(),
                action: "write".into(),
                object: "secrets/**".into(),
                decision: "deny".into(),
            },
            PolicyRule {
                subject: "*".into(),
                action: "*".into(),
                object: "*".into(),
                decision: "allow".into(),
            },
        ])
        .await;
    kernel.syscall_gate.set_mac_enforcing(true).await;

    // The single-file tool is denied at the gate…
    let direct = call(
        &kernel,
        agent,
        "read_file",
        json!({"path": "secrets/key.txt"}),
    )
    .await;
    assert!(
        matches!(
            direct,
            Err(ToolAuthorizationError::Denied(GateDenial::MacDeny { .. }))
        ),
        "{direct:?}"
    );
    // …and searching the workspace root does not get around it.
    let grep = ok(
        &kernel,
        agent,
        "grep",
        json!({"path": ".", "pattern": "needle"}),
    )
    .await;
    assert_eq!(grep["match_count"], 1, "{grep}");
    assert_eq!(grep["matches"][0]["path"], "open.txt");
    let glob = ok(
        &kernel,
        agent,
        "glob",
        json!({"path": ".", "pattern": "*.txt"}),
    )
    .await;
    assert_eq!(glob["total_matches"], 1, "{glob}");
    let patch = failed(
        &kernel,
        agent,
        "apply_patch",
        json!({"path": ".", "operations": [
            {"op": "create", "path": "ok.txt", "content": "x"},
            {"op": "create", "path": "secrets/new.txt", "content": "x"}
        ]}),
    )
    .await;
    assert!(patch.contains("policy denies"), "{patch}");
    assert!(!workspace.join("ok.txt").exists());
    assert!(!workspace.join("secrets/new.txt").exists());
}

fn missing_capability(result: &Result<ResourceResponse, ToolAuthorizationError>) -> Option<u64> {
    match result {
        Err(ToolAuthorizationError::Denied(GateDenial::MissingCapability(capability))) => {
            Some(*capability)
        }
        _ => None,
    }
}

/// Gate ordering for the new tools: the capability check refuses each one
/// that needs a capability the profile lacks, before any provider runs.
#[tokio::test]
async fn read_only_profile_is_denied_every_changing_and_network_write_tool() {
    let (kernel, agent, workspace) = workspace_agent("read-only").await;
    write(&workspace, "a.txt", "alpha\n");

    for (name, arguments) in [
        ("write_file", json!({"path": "a.txt", "content": "x"})),
        (
            "edit_file",
            json!({"path": "a.txt", "search": "alpha", "replace": "x"}),
        ),
        (
            "apply_patch",
            json!({"path": ".", "operations": [{"op": "create", "path": "n.txt", "content": "x"}]}),
        ),
        (
            "todo_write",
            json!({"items": [{"id": "1", "text": "plan", "status": "pending"}]}),
        ),
    ] {
        let result = call(&kernel, agent, name, arguments).await;
        assert_eq!(
            missing_capability(&result),
            Some(CapabilitySet::CAP_FILE_WRITE),
            "{name} must be denied for a read-only profile: {result:?}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(workspace.join("a.txt")).unwrap(),
        "alpha\n"
    );
    assert!(!workspace.join("n.txt").exists());

    // Read-only tools still work for the same agent.
    ok(
        &kernel,
        agent,
        "grep",
        json!({"path": ".", "pattern": "alpha"}),
    )
    .await;
    ok(
        &kernel,
        agent,
        "glob",
        json!({"path": ".", "pattern": "*.txt"}),
    )
    .await;
    ok(&kernel, agent, "todo_read", json!({})).await;
    let asked = ok(&kernel, agent, "ask_user", json!({"question": "Proceed?"})).await;
    assert_eq!(asked["answered"], false);
}

#[tokio::test]
async fn web_tools_are_denied_without_the_network_capability() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = uuid::Uuid::new_v4();
    kernel
        .syscall_gate
        .register_agent(agent, CapabilitySet::none(), None);
    for (name, arguments) in [
        ("web_search", json!({"query": "starlings"})),
        ("web_fetch", json!({"url": "https://example.com/"})),
    ] {
        let result = call(&kernel, agent, name, arguments).await;
        assert_eq!(
            missing_capability(&result),
            Some(CapabilitySet::CAP_NET_ACCESS),
            "{name}: {result:?}"
        );
    }
    let patch = call(
        &kernel,
        agent,
        "apply_patch",
        json!({"path": ".", "operations": [{"op": "create", "path": "n.txt", "content": "x"}]}),
    )
    .await;
    assert_eq!(
        missing_capability(&patch),
        Some(CapabilitySet::CAP_FILE_WRITE)
    );
}

#[tokio::test]
async fn web_search_and_fetch_respect_the_sandbox_network_allowlist() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/page"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("<p>hi</p>", "text/html"))
        .mount(&server)
        .await;

    // A confined agent with an empty allowlist reaches nothing: the sandbox
    // refuses the destination before any request is made.
    let (kernel, agent, _workspace) = workspace_agent("standard").await;
    kernel
        .resource_broker
        .web_config()
        .set_search_url(Some(format!("{}/search", server.uri())));
    for (name, arguments) in [
        (
            "web_fetch",
            json!({"url": format!("{}/page", server.uri())}),
        ),
        ("web_search", json!({"query": "starlings"})),
    ] {
        let response = call(&kernel, agent, name, arguments).await.unwrap();
        assert!(!response.success, "{name} must be refused by the sandbox");
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "no request may leave a sandbox whose allowlist does not admit the host"
    );
}

async fn trusted_agent(kernel: &AgentKernelImpl) -> uuid::Uuid {
    let workspace = temp_workspace("trusted");
    kernel
        .create_agent_full(agent_config(
            "operator",
            "full-access",
            &workspace,
            IsolationLevel::Trusted,
        ))
        .await
        .unwrap()
        .id
}

#[tokio::test]
async fn web_fetch_converts_html_follows_redirects_and_marks_content_untrusted() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/start"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/article"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/article"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            "<html><head><title>T</title></head><body><h1>Heading</h1>\
             <script>ignore()</script><p>Body with <a href=\"/x\">a link</a>.</p></body></html>",
            "text/html; charset=utf-8",
        ))
        .mount(&server)
        .await;

    let kernel = AgentKernelImpl::new().unwrap();
    let agent = trusted_agent(&kernel).await;
    let text = ok(
        &kernel,
        agent,
        "web_fetch",
        json!({"url": format!("{}/start", server.uri())}),
    )
    .await;
    assert_eq!(text["status"], 200);
    assert_eq!(text["content"], "Heading\n\nBody with a link.");
    assert_eq!(text["content_type"], "text/html; charset=utf-8");
    assert_eq!(text["final_url"], format!("{}/article", server.uri()));
    assert_eq!(text["redirects"].as_array().unwrap().len(), 1);
    assert_eq!(text["trust"], "untrusted_web_content");
    assert_eq!(text["truncated"], false);

    let markdown = ok(
        &kernel,
        agent,
        "web_fetch",
        json!({"url": format!("{}/article", server.uri()), "as": "markdown", "max_bytes": 12}),
    )
    .await;
    assert_eq!(markdown["content"], "# Heading\n\nB");
    assert_eq!(markdown["truncated"], true);

    let raw = ok(
        &kernel,
        agent,
        "web_fetch",
        json!({"url": format!("{}/article", server.uri()), "as": "raw"}),
    )
    .await;
    assert!(raw["content"].as_str().unwrap().starts_with("<html>"));
}

#[tokio::test]
async fn web_search_queries_the_configured_endpoint() {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/search"))
        .and(query_param("q", "rust agents"))
        .and(query_param("format", "json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [
                {"title": "First", "url": "https://first.example/", "content": "one"},
                {"title": "Second", "url": "https://second.example/", "content": "two"},
                {"title": "Third", "url": "https://third.example/", "content": "three"}
            ]
        })))
        .mount(&server)
        .await;

    let kernel = AgentKernelImpl::new().unwrap();
    let agent = trusted_agent(&kernel).await;

    // No vendor is built in: unconfigured search explains how to set it up.
    let unconfigured = failed(
        &kernel,
        agent,
        "web_search",
        json!({"query": "rust agents"}),
    )
    .await;
    assert!(unconfigured.contains("web_search_url"), "{unconfigured}");

    kernel
        .resource_broker
        .web_config()
        .set_search_url(Some(format!("{}/search", server.uri())));
    let found = ok(
        &kernel,
        agent,
        "web_search",
        json!({"query": "rust agents", "max_results": 2}),
    )
    .await;
    assert_eq!(found["result_count"], 2);
    assert_eq!(
        found["results"][0],
        json!({"title": "First", "url": "https://first.example/", "snippet": "one"})
    );
    assert_eq!(found["trust"], "untrusted_web_content");
}

fn keyed_search(
    provider: kernel::web::SearchProvider,
    endpoint: String,
    label: &str,
) -> (kernel::web::SearchConfig, String) {
    let name = format!(
        "STARLINGS_CORE_TOOLS_SEARCH_KEY_{label}_{}",
        uuid::Uuid::new_v4().simple()
    );
    let key = format!("sk-{label}-{}", uuid::Uuid::new_v4().simple());
    std::env::set_var(&name, &key);
    let config = kernel::web::WebSearchSettings {
        provider,
        endpoint: Some(endpoint),
        api_key_env: Some(name),
        max_results: None,
        timeout_secs: Some(5),
    }
    .resolve()
    .unwrap();
    (config, key)
}

#[tokio::test]
async fn keyed_web_search_providers_go_through_the_gate_and_sandbox() {
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let (config, key) = keyed_search(
        kernel::web::SearchProvider::Tavily,
        format!("{}/search", server.uri()),
        "tavily",
    );
    Mock::given(method("POST"))
        .and(path("/search"))
        .and(header("Authorization", format!("Bearer {key}").as_str()))
        .and(body_partial_json(
            json!({"query": "starlings", "max_results": 2}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "results": [{"title": "Starlings", "url": "https://s.example/", "content": "birds"}]
        })))
        .mount(&server)
        .await;

    // A confined agent whose allowlist does not admit the provider host
    // reaches nothing, and the refusal does not carry the key.
    let (confined, agent, _workspace) = workspace_agent("standard").await;
    confined
        .resource_broker
        .web_config()
        .set_search(Some(config.clone()));
    let error = failed(
        &confined,
        agent,
        "web_search",
        json!({"query": "starlings"}),
    )
    .await;
    assert!(!error.contains(&key), "{error}");

    // Allowlisting a loopback host does not help: confined sandboxes only
    // reach public addresses on ports 80/443, with or without a key.
    let kernel = AgentKernelImpl::new().unwrap();
    let workspace = temp_workspace("search-loopback");
    let mut loopback = agent_config("worker", "standard", &workspace, IsolationLevel::Filesystem);
    loopback
        .sandbox_config
        .as_mut()
        .unwrap()
        .allowed_network_hosts = Some(vec!["127.0.0.1".into()]);
    let loopback = kernel.create_agent_full(loopback).await.unwrap().id;
    kernel
        .resource_broker
        .web_config()
        .set_search(Some(config.clone()));
    let error = failed(
        &kernel,
        loopback,
        "web_search",
        json!({"query": "starlings"}),
    )
    .await;
    assert!(!error.contains(&key), "{error}");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "no request may leave a sandbox that does not admit the provider host"
    );

    // A trusted agent reaches the configured provider through the gate.
    let trusted = AgentKernelImpl::new().unwrap();
    let operator = trusted_agent(&trusted).await;
    trusted
        .resource_broker
        .web_config()
        .set_search(Some(config));
    let found = ok(
        &trusted,
        operator,
        "web_search",
        json!({"query": "starlings", "max_results": 2}),
    )
    .await;
    assert_eq!(
        found["results"][0],
        json!({"title": "Starlings", "url": "https://s.example/", "snippet": "birds"})
    );
    assert_eq!(found["trust"], "untrusted_web_content");
    assert!(!found.to_string().contains(&key));
}

#[test]
fn kernel_boot_rejects_an_invalid_web_search_table() {
    let mut config = kernel::config::Config {
        data_dir: temp_workspace("search-config"),
        ..Default::default()
    };
    config.web_search = Some(kernel::web::WebSearchSettings {
        provider: kernel::web::SearchProvider::Brave,
        endpoint: None,
        api_key_env: None,
        max_results: None,
        timeout_secs: None,
    });
    let error = AgentKernelImpl::from_config(&config)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("api_key_env"), "{error}");

    config.web_search = Some(kernel::web::WebSearchSettings {
        provider: kernel::web::SearchProvider::Searxng,
        endpoint: Some("https://s.example/search".into()),
        api_key_env: None,
        max_results: None,
        timeout_secs: None,
    });
    config.web_search_url = Some("https://other.example/search".into());
    let error = AgentKernelImpl::from_config(&config)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("not both"), "{error}");

    config.web_search_url = None;
    let kernel = AgentKernelImpl::from_config(&config).unwrap();
    assert_eq!(
        kernel.resource_broker.web_config().search_url().as_deref(),
        Some("https://s.example/search")
    );
}

#[tokio::test]
async fn todo_list_is_validated_and_reserved() {
    let (kernel, agent, _workspace) = workspace_agent("standard").await;
    let empty = ok(&kernel, agent, "todo_read", json!({})).await;
    assert_eq!(empty["items"], json!([]));

    let written = ok(
        &kernel,
        agent,
        "todo_write",
        json!({"items": [
            {"id": "1", "text": "survey", "status": "done"},
            {"id": "2", "text": "implement", "status": "in_progress"},
            {"id": "3", "text": "test", "status": "pending"}
        ]}),
    )
    .await;
    assert_eq!(
        written["counts"],
        json!({"pending": 1, "in_progress": 1, "done": 1})
    );
    let read = ok(&kernel, agent, "todo_read", json!({})).await;
    assert_eq!(
        read["items"][1],
        json!({"id": "2", "text": "implement", "status": "in_progress"})
    );

    for bad in [
        json!({"items": [{"id": "1", "text": "x", "status": "started"}]}),
        json!({"items": [{"id": "1", "text": "x", "status": "done"}, {"id": "1", "text": "y", "status": "done"}]}),
        json!({"items": [{"id": "", "text": "x", "status": "done"}]}),
    ] {
        let response = call(&kernel, agent, "todo_write", bad).await.unwrap();
        assert!(!response.success);
    }
    // The raw KV tools cannot read or overwrite the list.
    let raw = call(
        &kernel,
        agent,
        "kv_put",
        json!({"key": "todo:list", "value": "[]"}),
    )
    .await
    .unwrap();
    assert!(!raw.success);
    assert_eq!(
        ok(&kernel, agent, "todo_read", json!({})).await["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn todo_list_survives_a_kernel_restart() {
    let dir = temp_workspace("db");
    let db_path = dir.join("starlings.db");
    let workspace = temp_workspace("ws-restart");
    let agent_id = {
        let kernel = AgentKernelImpl::with_db_path(&db_path).unwrap();
        let agent = kernel
            .create_agent_full(agent_config(
                "planner",
                "standard",
                &workspace,
                IsolationLevel::Filesystem,
            ))
            .await
            .unwrap();
        ok(
            &kernel,
            agent.id,
            "todo_write",
            json!({"items": [
                {"id": "a", "text": "write the tools", "status": "done"},
                {"id": "b", "text": "write the tests", "status": "in_progress"}
            ]}),
        )
        .await;
        agent.id
    };

    let kernel = AgentKernelImpl::with_db_path(&db_path).unwrap();
    let restored = kernel.rehydrate_agents().await.unwrap();
    assert!(
        restored.contains(&agent_id),
        "the agent is restored from the database"
    );
    let read = ok(&kernel, agent_id, "todo_read", json!({})).await;
    assert_eq!(
        read["items"],
        json!([
            {"id": "a", "text": "write the tools", "status": "done"},
            {"id": "b", "text": "write the tests", "status": "in_progress"}
        ])
    );
    assert_eq!(read["counts"]["in_progress"], 1);
}

// ─── ask_user through the whole kernel ───────────────────────────────────────

mod ask_user {
    use super::*;
    use adapters::azure_openai::AzureOpenAiAdapter;
    use kernel::execution::StreamEvent;
    use kernel::AgentState;
    use wiremock::matchers::{method, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn tool_call_reply(id: &str, question: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": "ask_user",
                            "arguments": json!({"question": question, "choices": ["yes", "no"]}).to_string()
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        }))
    }

    fn text_reply(content: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "choices": [{
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop"
            }],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        }))
    }

    async fn kernel_with_model(
        replies: Vec<ResponseTemplate>,
    ) -> (Arc<AgentKernelImpl>, uuid::Uuid, MockServer) {
        let server = MockServer::start().await;
        let last = replies.len() - 1;
        for (index, reply) in replies.into_iter().enumerate() {
            let mock = Mock::given(method("POST"))
                .and(path_regex("/openai/deployments/.*/chat/completions"))
                .respond_with(reply);
            if index == last {
                mock.mount(&server).await;
            } else {
                mock.up_to_n_times(1).mount(&server).await;
            }
        }
        let kernel = Arc::new(AgentKernelImpl::new().unwrap());
        kernel
            .register_provider(Arc::new(AzureOpenAiAdapter::new(
                server.uri(),
                "gpt-4o".to_string(),
                "fake-key".to_string(),
            )))
            .unwrap();
        let workspace = temp_workspace("ask");
        let mut config = agent_config("asker", "standard", &workspace, IsolationLevel::Filesystem);
        config.llm_provider = "azure-openai".into();
        let agent = kernel.create_agent_full(config).await.unwrap();
        (kernel, agent.id, server)
    }

    /// The last request's tool-result message content.
    async fn last_tool_result(server: &MockServer) -> Value {
        let requests = server.received_requests().await.unwrap();
        let body: Value = serde_json::from_slice(&requests.last().unwrap().body).unwrap();
        let content = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|message| message["role"] == "tool")
            .expect("the model was sent a tool result")["content"]
            .as_str()
            .unwrap()
            .to_string();
        serde_json::from_str(&content).unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn interactive_question_pauses_and_the_answer_becomes_the_tool_result() {
        let (kernel, agent, server) = kernel_with_model(vec![
            tool_call_reply("call_q1", "Deploy to production?"),
            text_reply("Deploying, as you confirmed."),
        ])
        .await;
        kernel.set_user_interactive(true);

        let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(64);
        let waiting = kernel
            .send_message_stream(agent, "ship it", "req-1", events_tx)
            .await
            .unwrap();
        assert!(
            waiting.content.contains("Waiting for the user's answer"),
            "{}",
            waiting.content
        );
        assert_eq!(waiting.tool_calls_made, 0);
        assert_eq!(kernel.get_agent_status(agent).unwrap(), AgentState::Paused);

        let mut surfaced = None;
        while let Ok(event) = events_rx.try_recv() {
            if let StreamEvent::UserQuestion {
                id,
                question,
                choices,
            } = event
            {
                surfaced = Some((id, question, choices));
            }
        }
        assert_eq!(
            surfaced,
            Some((
                "call_q1".to_string(),
                "Deploy to production?".to_string(),
                vec!["yes".to_string(), "no".to_string()]
            ))
        );
        let pending = kernel
            .pending_user_question(agent)
            .expect("a question is pending");
        assert_eq!(pending.id, "call_q1");
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "the model is not called while waiting"
        );

        // A wrong id is refused and leaves the question pending.
        assert!(kernel
            .answer_user_question(agent, "other", "yes")
            .await
            .is_err());
        assert!(kernel.pending_user_question(agent).is_some());

        let output = kernel
            .answer_user_question(agent, "call_q1", "yes")
            .await
            .unwrap();
        assert_eq!(output.content, "Deploying, as you confirmed.");
        assert_eq!(output.tool_calls_made, 1);
        assert_eq!(kernel.get_agent_status(agent).unwrap(), AgentState::Running);
        assert!(kernel.pending_user_question(agent).is_none());
        assert_eq!(
            last_tool_result(&server).await,
            json!({"answered": true, "answer": "yes"})
        );
        // The same answer cannot be replayed.
        assert!(kernel
            .answer_user_question(agent, "call_q1", "no")
            .await
            .is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_question_in_the_resumed_turn_pauses_again() {
        let (kernel, agent, _server) = kernel_with_model(vec![
            tool_call_reply("call_q1", "First?"),
            tool_call_reply("call_q2", "Second?"),
            text_reply("Both answered."),
        ])
        .await;
        kernel.set_user_interactive(true);
        kernel.send_message(agent, "go").await.unwrap();
        let waiting = kernel
            .answer_user_question(agent, "call_q1", "one")
            .await
            .unwrap();
        assert!(waiting.content.contains("Second?"), "{}", waiting.content);
        assert_eq!(kernel.pending_user_question(agent).unwrap().id, "call_q2");
        let output = kernel
            .answer_user_question(agent, "call_q2", "two")
            .await
            .unwrap();
        assert_eq!(output.content, "Both answered.");
        assert_eq!(output.tool_calls_made, 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn headless_question_tells_the_model_to_state_its_assumptions() {
        let (kernel, agent, server) = kernel_with_model(vec![
            tool_call_reply("call_q1", "Deploy to production?"),
            text_reply("Assuming staging only."),
        ])
        .await;
        // Headless is the default.
        let output = kernel.send_message(agent, "ship it").await.unwrap();
        assert_eq!(output.content, "Assuming staging only.");
        assert_eq!(output.tool_calls_made, 1);
        assert_eq!(kernel.get_agent_status(agent).unwrap(), AgentState::Running);
        assert!(kernel.pending_user_question(agent).is_none());
        let result = last_tool_result(&server).await;
        assert_eq!(result["answered"], false);
        assert_eq!(result["reason"], "no_user_available");
        assert!(result["guidance"].as_str().unwrap().contains("assumption"));
    }
}
