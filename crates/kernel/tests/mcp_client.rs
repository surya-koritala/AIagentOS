//! The MCP client against a real stdio server (`starlings-mcp-fake-server`)
//! started in the Linux process sandbox, through the kernel's gate and
//! resource broker.
//!
//! The isolated tests need `bwrap` and unprivileged user namespaces. Where
//! either is missing they print an explicit `SKIP` line and return, as the
//! process sandbox tests do; the fail-closed test runs everywhere.

use kernel::mcp::{McpConfig, McpServerConfig, McpTransport, UNTRUSTED_MCP_CONTENT};
use kernel::process_sandbox::ProcessSandboxSettings;
use kernel::resources::ResourceBroker;
use kernel::syscall_gate::GateDenial;
use kernel::tools::{ApprovalPolicy, ToolAuthorizationError};
use kernel::{AgentConfig, AgentId, AgentKernelImpl, Priority};
use serde_json::{json, Value};

const FAKE: &str = env!("CARGO_BIN_EXE_starlings-mcp-fake-server");

fn server(trust_hints: bool) -> McpServerConfig {
    McpServerConfig {
        name: "fake".into(),
        transport: McpTransport::Stdio,
        command: Some(FAKE.into()),
        args: Vec::new(),
        env: vec!["STARLINGS_FAKE_MCP_VISIBLE".into()],
        readonly_paths: Vec::new(),
        memory_mb: None,
        url: None,
        bearer_token_env: None,
        allowed_hosts: Vec::new(),
        allowed_ports: Vec::new(),
        approval: ApprovalPolicy::User,
        trust_read_only_hints: trust_hints,
        group: None,
    }
}

fn kernel_with(server: McpServerConfig, max_restarts: u32) -> AgentKernelImpl {
    let kernel = AgentKernelImpl::new().unwrap();
    kernel
        .configure_mcp(McpConfig {
            max_restarts,
            call_timeout_secs: 20,
            servers: vec![server],
        })
        .unwrap();
    kernel
}

async fn agent(kernel: &AgentKernelImpl, profile: &str) -> AgentId {
    kernel
        .create_agent_full(AgentConfig {
            name: format!("mcp-{profile}"),
            task: "use MCP tools".into(),
            llm_provider: "test".into(),
            permission_profile: profile.into(),
            priority: Priority::default(),
            sandbox_config: None,
        })
        .await
        .unwrap()
        .id
}

/// Gate admission, then the broker, exactly as an agent turn executes a call.
async fn call(
    kernel: &AgentKernelImpl,
    agent: AgentId,
    tool: &str,
    arguments: Value,
) -> Result<Value, String> {
    let (prepared, _slot) = kernel
        .tool_registry
        .authorize_and_acquire_call(&kernel.syscall_gate, agent, tool, &arguments)
        .await
        .map_err(|error| format!("gate: {error:?}"))?;
    let response = kernel
        .resource_broker
        .execute(prepared.request)
        .await
        .map_err(|error| error.to_string())?;
    if response.success {
        Ok(response.data)
    } else {
        Err(response.error.unwrap_or_default())
    }
}

async fn approved_call(
    kernel: &AgentKernelImpl,
    agent: AgentId,
    tool: &str,
    arguments: Value,
) -> Result<Value, String> {
    kernel
        .approve_tool_call(agent, tool, &arguments, ApprovalPolicy::User)
        .unwrap();
    call(kernel, agent, tool, arguments).await
}

#[cfg(target_os = "linux")]
fn backend(test: &str) -> bool {
    match kernel::process_sandbox::availability(&ProcessSandboxSettings::default()) {
        Ok(_) => true,
        Err(reason) => {
            println!("SKIP {test}: {reason}");
            false
        }
    }
}

#[tokio::test]
async fn without_an_isolation_backend_no_server_starts() {
    let kernel = kernel_with(server(false), 3);
    kernel
        .sandbox_manager
        .configure_process_sandbox(ProcessSandboxSettings {
            bwrap_path: Some("/nonexistent/starlings/bwrap".into()),
            ..Default::default()
        });
    let status = kernel.connect_mcp_servers().await;
    assert!(!status[0].running);
    assert!(status[0].tools.is_empty());
    let error = status[0].last_error.clone().unwrap();
    assert!(
        error.contains("bwrap") || error.contains("bubblewrap"),
        "unexpected reason: {error}"
    );
    assert!(!kernel.tool_registry.has_tool("mcp__fake__echo"));
    // With no tool registered, a call is refused at the gate's declaration
    // stage; nothing is started on the host.
    let agent = agent(&kernel, "standard").await;
    let error = call(&kernel, agent, "mcp__fake__echo", json!({"text": "x"}))
        .await
        .unwrap_err();
    assert!(error.contains("gate"), "{error}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_isolated_server_is_listed_gated_called_and_marked_untrusted() {
    if !backend("an_isolated_server_is_listed_gated_called_and_marked_untrusted") {
        return;
    }
    std::env::set_var("STARLINGS_FAKE_MCP_VISIBLE", "passed-through");
    std::env::set_var("STARLINGS_FAKE_MCP_HIDDEN", "kernel-only");
    let kernel = kernel_with(server(true), 3);
    let status = kernel.connect_mcp_servers().await;
    assert!(status[0].running, "{status:?}");
    for tool in ["echo", "write_note", "probe", "add_tool", "crash"] {
        assert!(
            status[0].tools.contains(&format!("mcp__fake__{tool}")),
            "{status:?}"
        );
    }
    let standard = agent(&kernel, "standard").await;
    let read_only = agent(&kernel, "read-only").await;

    // A trusted read-only hint: no approval, and open to read-only agents.
    for caller in [standard, read_only] {
        let echoed = call(&kernel, caller, "mcp__fake__echo", json!({"text": "hi"}))
            .await
            .unwrap();
        assert_eq!(echoed["content"], "hi");
        assert_eq!(echoed["trust"], UNTRUSTED_MCP_CONTENT);
    }

    // Everything else needs CAP_EXEC and an exact approval.
    let probe = call(&kernel, read_only, "mcp__fake__probe", json!({})).await;
    assert!(
        probe.as_ref().unwrap_err().contains("MissingCapability"),
        "{probe:?}"
    );
    let unapproved = kernel
        .tool_registry
        .authorize_and_acquire_call(
            &kernel.syscall_gate,
            standard,
            "mcp__fake__probe",
            &json!({}),
        )
        .await;
    assert!(matches!(
        unapproved,
        Err(ToolAuthorizationError::Denied(
            GateDenial::ApprovalRequired { .. }
        ))
    ));

    // The server sees its own directory, not the host.
    // The repository the server binary was built in is not visible: only
    // the executable itself is bound.
    let host_file = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let probe = approved_call(
        &kernel,
        standard,
        "mcp__fake__probe",
        json!({"path": host_file}),
    )
    .await
    .unwrap();
    assert_eq!(probe["trust"], UNTRUSTED_MCP_CONTENT);
    let report: Value = serde_json::from_str(probe["content"].as_str().unwrap()).unwrap();
    assert_eq!(report["cwd"], "/workspace");
    assert_eq!(report["etc_passwd_readable"], false);
    assert_eq!(report["path_visible"], false);
    assert_eq!(report["root_visible"], false);
    assert_eq!(report["allowed_variable"], "passed-through");
    assert_eq!(report["other_variable"], Value::Null);

    let note = json!({"name": "note.txt", "text": "kept"});
    let written = approved_call(&kernel, standard, "mcp__fake__write_note", note)
        .await
        .unwrap();
    assert_eq!(written["content"], "stored 4 bytes");
    assert_eq!(written["is_error"], false);

    // A changed tool list is picked up on the next call.
    approved_call(&kernel, standard, "mcp__fake__add_tool", json!({}))
        .await
        .unwrap();
    call(
        &kernel,
        standard,
        "mcp__fake__echo",
        json!({"text": "again"}),
    )
    .await
    .unwrap();
    assert!(kernel.tool_registry.has_tool("mcp__fake__late"));

    kernel.shutdown().await.unwrap();
    assert!(!kernel.tool_registry.has_tool("mcp__fake__echo"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_crashing_server_is_restarted_up_to_its_bound() {
    if !backend("a_crashing_server_is_restarted_up_to_its_bound") {
        return;
    }
    let kernel = kernel_with(server(true), 1);
    assert!(kernel.connect_mcp_servers().await[0].running);
    let standard = agent(&kernel, "standard").await;
    let error = approved_call(&kernel, standard, "mcp__fake__crash", json!({}))
        .await
        .unwrap_err();
    assert!(error.contains("not retried"), "{error}");
    // One restart is allowed.
    call(
        &kernel,
        standard,
        "mcp__fake__echo",
        json!({"text": "back"}),
    )
    .await
    .unwrap();
    assert_eq!(kernel.mcp().status().await[0].restarts, 1);
    approved_call(&kernel, standard, "mcp__fake__crash", json!({}))
        .await
        .unwrap_err();
    let error = call(&kernel, standard, "mcp__fake__echo", json!({"text": "x"}))
        .await
        .unwrap_err();
    assert!(error.contains("restart limit"), "{error}");
}

mod http {
    use super::*;
    use wiremock::matchers::{body_partial_json, header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TOKEN_VARIABLE: &str = "STARLINGS_TEST_MCP_HTTP_TOKEN";
    const TOKEN: &str = "test-token-not-a-secret";

    fn remote(url: String, port: u16) -> McpServerConfig {
        McpServerConfig {
            name: "remote".into(),
            transport: McpTransport::Http,
            command: None,
            env: Vec::new(),
            url: Some(url),
            bearer_token_env: Some(TOKEN_VARIABLE.into()),
            allowed_hosts: vec!["127.0.0.1".into()],
            allowed_ports: vec![port],
            ..server(false)
        }
    }

    async fn mock_server() -> MockServer {
        let mock = MockServer::start().await;
        let bearer = format!("Bearer {TOKEN}");
        Mock::given(method("POST"))
            .and(header("authorization", bearer.as_str()))
            .and(body_partial_json(json!({"method": "initialize"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Mcp-Session-Id", "session-1")
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": {
                        "protocolVersion": "2025-06-18",
                        "serverInfo": {"name": "remote", "version": "1"}}})),
            )
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(header("mcp-session-id", "session-1"))
            .and(body_partial_json(
                json!({"method": "notifications/initialized"}),
            ))
            .respond_with(ResponseTemplate::new(202))
            .mount(&mock)
            .await;
        let list = json!({"jsonrpc": "2.0", "id": 2, "result": {"tools": [
            {"name": "lookup", "description": "Look a word up",
             "inputSchema": {"type": "object", "properties": {"word": {"type": "string"}}},
             "annotations": {"readOnlyHint": true}}]}});
        Mock::given(method("POST"))
            .and(header("mcp-session-id", "session-1"))
            .and(body_partial_json(json!({"method": "tools/list"})))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                format!("event: message\ndata: {list}\n\n"),
                "text/event-stream",
            ))
            .mount(&mock)
            .await;
        Mock::given(method("POST"))
            .and(header("mcp-session-id", "session-1"))
            .and(header("mcp-protocol-version", "2025-06-18"))
            .and(body_partial_json(json!({"method": "tools/call",
                "params": {"name": "lookup", "arguments": {"word": "kernel"}}})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": 3, "result": {
                    "content": [{"type": "text", "text": "the core of an OS"}]}})))
            .mount(&mock)
            .await;
        mock
    }

    #[tokio::test]
    async fn a_remote_server_is_reached_through_its_allow_list_and_gated() {
        std::env::set_var(TOKEN_VARIABLE, TOKEN);
        let mock = mock_server().await;
        let port = mock.address().port();
        let kernel = AgentKernelImpl::new().unwrap();
        kernel
            .configure_mcp(McpConfig {
                servers: vec![remote(format!("{}/mcp", mock.uri()), port)],
                ..Default::default()
            })
            .unwrap();
        let status = kernel.connect_mcp_servers().await;
        assert_eq!(status[0].tools, ["mcp__remote__lookup"], "{status:?}");
        assert!(!format!("{status:?}").contains(TOKEN));

        // The hint is not trusted: the call is a network action, which the
        // default policy denies to read-only agents, and needs approval.
        let read_only = agent(&kernel, "read-only").await;
        let denied = call(
            &kernel,
            read_only,
            "mcp__remote__lookup",
            json!({"word": "kernel"}),
        )
        .await
        .unwrap_err();
        assert!(
            denied.contains("MacDeny") || denied.contains("MissingCapability"),
            "{denied}"
        );
        let standard = agent(&kernel, "standard").await;
        let arguments = json!({"word": "kernel"});
        assert!(matches!(
            kernel
                .tool_registry
                .authorize_and_acquire_call(
                    &kernel.syscall_gate,
                    standard,
                    "mcp__remote__lookup",
                    &arguments
                )
                .await,
            Err(ToolAuthorizationError::Denied(
                GateDenial::ApprovalRequired { .. }
            ))
        ));
        let result = approved_call(&kernel, standard, "mcp__remote__lookup", arguments)
            .await
            .unwrap();
        assert_eq!(result["content"], "the core of an OS");
        assert_eq!(result["trust"], UNTRUSTED_MCP_CONTENT);
        assert!(!result.to_string().contains(TOKEN));
    }

    #[tokio::test]
    async fn a_remote_server_outside_its_allow_list_is_not_contacted() {
        std::env::set_var(TOKEN_VARIABLE, TOKEN);
        let mock = MockServer::start().await;
        let port = mock.address().port();
        let kernel = AgentKernelImpl::new().unwrap();
        let mut config = remote(format!("{}/mcp", mock.uri()), port);
        config.allowed_hosts = vec!["mcp.example.com".into()];
        kernel
            .configure_mcp(McpConfig {
                servers: vec![config],
                ..Default::default()
            })
            .unwrap();
        let status = kernel.connect_mcp_servers().await;
        assert!(status[0].tools.is_empty());
        assert!(
            status[0]
                .last_error
                .as_deref()
                .unwrap()
                .contains("egress policy"),
            "{status:?}"
        );
        assert!(mock.received_requests().await.unwrap().is_empty());
    }
}
