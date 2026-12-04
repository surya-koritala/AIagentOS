//! Integration test: drive the TUI's `App::refresh` against a real in-memory
//! kernel behind a `SyscallServer` over loopback — no terminal, no external
//! services. (Rendering and the key loop are exercised by `app`'s unit tests.)

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use kernel::auth::Role;
use kernel::syscall_server::SyscallServer;
use kernel::AgentKernelImpl;
use starlings_sdk::{
    ConnectionProfile, KernelClient, PackageArchive, PackagePayload, PackageSigningKey,
};
use starlings_tui::app::{App, DataFreshness};
use starlings_tui::TuiClient;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

fn signed_package_payload(name: &str, version: &str, publisher: &str) -> PackagePayload {
    serde_json::from_value(serde_json::json!({
        "schema_version": 1,
        "package": {
            "name": name,
            "version": version,
            "description": "TUI exact package mutation regression",
            "publisher": publisher,
            "license": "AGPL-3.0-only",
            "dependencies": [],
            "capabilities_required": ["CAP_FILE_READ"],
            "tools_required": []
        },
        "agent": {
            "name": name,
            "description": "Runs through normal tenant admission",
            "task": "prove TUI signed package lifecycle",
            "entry": "start",
            "provider": "stub",
            "profile": "read-only",
            "priority": 3,
            "nice": null,
            "tools": [],
            "memory": []
        },
        "files": [],
        "sbom": {
            "format": "SPDX-2.3",
            "components": []
        }
    }))
    .expect("valid signed package fixture")
}

async fn proxy_connection(
    client: TcpStream,
    backend: std::net::SocketAddr,
    drop_snapshot_reply: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let backend = TcpStream::connect(backend).await?;
    let (client_read, mut client_write) = client.into_split();
    let (backend_read, mut backend_write) = backend.into_split();
    let mut client_read = BufReader::new(client_read);
    let mut backend_read = BufReader::new(backend_read);
    let mut request = String::new();
    let mut reply = String::new();

    loop {
        request.clear();
        if client_read.read_line(&mut request).await? == 0 {
            return Ok(());
        }
        backend_write.write_all(request.as_bytes()).await?;
        backend_write.flush().await?;
        reply.clear();
        if backend_read.read_line(&mut reply).await? == 0 {
            return Ok(());
        }
        let drop_reply = serde_json::from_str::<serde_json::Value>(&request)
            .ok()
            .and_then(|value| value["op"].as_str().map(|op| op == "operator_snapshot"))
            .unwrap_or(false)
            && drop_snapshot_reply.swap(false, Ordering::SeqCst);
        if drop_reply {
            return Ok(());
        }
        client_write.write_all(reply.as_bytes()).await?;
        client_write.flush().await?;
    }
}

async fn spawn_drop_proxy(
    backend: std::net::SocketAddr,
) -> (
    std::net::SocketAddr,
    Arc<AtomicBool>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let drop_snapshot_reply = Arc::new(AtomicBool::new(false));
    let task_flag = Arc::clone(&drop_snapshot_reply);
    let task = tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let flag = Arc::clone(&task_flag);
            tokio::spawn(async move {
                let _ = proxy_connection(client, backend, flag).await;
            });
        }
    });
    (address, drop_snapshot_reply, task)
}

#[tokio::test]
async fn refresh_pulls_live_agents_gate_and_node_load() {
    // Boot a kernel node.
    let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
    let server = SyscallServer::bind(kernel, "127.0.0.1:0")
        .await
        .expect("bind");
    let addr = server.local_addr().expect("addr");
    tokio::spawn(server.serve());

    let mut client = KernelClient::connect(addr).await.expect("connect");
    let mut app = App::new(addr.to_string());

    // Empty to start.
    app.refresh(&mut client).await.expect("refresh");
    assert!(app.agents.is_empty());
    assert_eq!(app.node.agent_count, 0);

    // Create two agents through the same server, then refresh.
    client
        .create_agent("watcher", "observe", None, None, None)
        .await
        .expect("create");
    client
        .create_agent("worker", "work", None, None, None)
        .await
        .expect("create");
    app.refresh(&mut client).await.expect("refresh");

    assert_eq!(app.agents.len(), 2, "TUI sees both agents");
    assert_eq!(app.node.agent_count, 2, "node load reflected");
    assert!(app.agents.iter().any(|a| a.name == "watcher"));
    // Gate stats round-trip (the enforcement view is reachable from the TUI).
    let _ = app.gate.allowed;
    assert!(app.selected_agent().is_some());
}

#[tokio::test]
async fn failed_refresh_keeps_last_known_data_and_marks_it_stale() {
    let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
    let server = SyscallServer::bind(kernel, "127.0.0.1:0")
        .await
        .expect("bind");
    let backend = server.local_addr().expect("addr");
    let server_task = tokio::spawn(server.serve());
    let (proxy, drop_snapshot_reply, proxy_task) = spawn_drop_proxy(backend).await;

    let mut client = KernelClient::connect(proxy).await.expect("connect");
    client
        .create_agent("cached", "remain visible", None, None, None)
        .await
        .expect("create");
    let mut app = App::new(proxy.to_string());
    app.refresh(&mut client).await.expect("initial refresh");
    let cached: Vec<_> = app
        .agents
        .iter()
        .map(|agent| (agent.id.clone(), agent.name.clone(), agent.state.clone()))
        .collect();

    drop_snapshot_reply.store(true, Ordering::SeqCst);
    app.refresh(&mut client)
        .await
        .expect_err("direct clients surface the lost response");

    assert_eq!(app.operator_state.freshness, DataFreshness::Stale);
    assert!(app.operator_state.last_error.is_some());
    let retained: Vec<_> = app
        .agents
        .iter()
        .map(|agent| (agent.id.clone(), agent.name.clone(), agent.state.clone()))
        .collect();
    assert_eq!(
        retained, cached,
        "stale data must not be cleared or replaced"
    );
    proxy_task.abort();
    server_task.abort();
}

#[tokio::test]
async fn profile_refresh_recovers_once_and_reports_the_reconnect_generation() {
    let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
    let server = SyscallServer::bind(kernel, "127.0.0.1:0")
        .await
        .expect("bind");
    let backend = server.local_addr().expect("addr");
    let server_task = tokio::spawn(server.serve());
    let (proxy, drop_snapshot_reply, proxy_task) = spawn_drop_proxy(backend).await;
    let profile = ConnectionProfile::plaintext(proxy.to_string());
    let mut client = TuiClient::connect_profile(&profile, None)
        .await
        .expect("profile connect");
    let mut app = App::new(proxy.to_string());
    app.refresh(&mut client).await.expect("initial refresh");

    drop_snapshot_reply.store(true, Ordering::SeqCst);
    app.refresh(&mut client)
        .await
        .expect("read-only refresh reconnects and replays once");

    assert_eq!(app.operator_state.freshness, DataFreshness::Fresh);
    assert!(app.operator_state.reconnected);
    assert_eq!(app.operator_state.reconnect_generation, 1);
    assert!(app.operator_state.label().contains("RECONNECTED #1"));
    proxy_task.abort();
    server_task.abort();
}

#[tokio::test]
async fn tunable_update_audit_and_rollback_use_the_public_tui_client() {
    let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
    let server = SyscallServer::bind(kernel, "127.0.0.1:0")
        .await
        .expect("bind");
    let addr = server.local_addr().expect("addr");
    let server_task = tokio::spawn(server.serve());
    let mut client = TuiClient::connect(&addr.to_string(), None)
        .await
        .expect("TUI public client");
    let mut app = App::new(addr.to_string());

    app.refresh(&mut client).await.expect("initial refresh");
    let initial = app
        .tunables
        .iter()
        .find(|tunable| tunable.name == kernel::operator_control::MAX_AGENTS)
        .cloned()
        .expect("max agents tunable");
    let changed = client
        .set_operator_tunable(&initial.name, 2, initial.revision)
        .await
        .expect("revision-checked TUI update");
    assert_eq!(changed.value, 2);
    assert_eq!(changed.revision, initial.revision + 1);

    client
        .set_operator_tunable(&initial.name, 3, initial.revision)
        .await
        .expect_err("stale TUI revision must fail closed");
    app.refresh(&mut client)
        .await
        .expect("refresh changed tunable");
    let projected = app
        .tunables
        .iter()
        .find(|tunable| tunable.name == initial.name)
        .expect("projected changed tunable");
    assert_eq!(projected.value, 2);
    assert_eq!(projected.revision, changed.revision);

    let audit = client
        .operator_tunable_audit(Some(initial.name.clone()), 20)
        .await
        .expect("TUI audit through public client");
    assert!(audit.iter().any(|entry| entry.action == "set"));
    assert!(audit.iter().any(|entry| entry.outcome == "denied"));
    app.set_tunable_audit(initial.name.clone(), audit);
    assert_eq!(
        app.tunable_audit_name.as_deref(),
        Some(initial.name.as_str())
    );

    let rolled_back = client
        .rollback_operator_tunable(&initial.name, initial.revision, changed.revision)
        .await
        .expect("revision-checked TUI rollback");
    assert_eq!(rolled_back.value, initial.value);
    assert_eq!(rolled_back.revision, changed.revision + 1);
    let audit = client
        .operator_tunable_audit(Some(initial.name.clone()), 20)
        .await
        .expect("post-rollback audit");
    assert!(audit.iter().any(|entry| entry.action == "rollback"));
    server_task.abort();
}

#[tokio::test]
async fn package_lifecycle_and_stale_confirmation_use_the_public_tui_client() {
    let kernel = Arc::new(AgentKernelImpl::new().expect("kernel new"));
    let tenant = kernel.create_tenant("tui-packages").await.unwrap();
    let admin = kernel
        .register_user(
            &tenant,
            "tui-package-admin",
            "tui-packages@example.invalid",
            Role::Admin,
        )
        .await
        .unwrap();
    let token = kernel
        .issue_api_key(&admin, "tui-package-admin")
        .await
        .unwrap();
    let server = SyscallServer::bind(Arc::clone(&kernel), "127.0.0.1:0")
        .await
        .expect("bind");
    let addr = server.local_addr().expect("addr");
    let server_task = tokio::spawn(server.serve());
    let mut client = TuiClient::connect(&addr.to_string(), Some(&token))
        .await
        .expect("authenticated TUI public client");
    let mut app = App::new(addr.to_string());

    let (signer, _) = PackageSigningKey::generate(&admin, "tui-release").unwrap();
    client
        .trust_package_key(
            &admin,
            signer.key_id(),
            &signer.public_key(),
            "2020-01-01T00:00:00Z",
            None,
            None,
        )
        .await
        .unwrap();
    let v1 = PackageArchive::sign(
        signed_package_payload("tui-runner", "1.0.0", &admin),
        &signer,
    )
    .unwrap();
    let v2 = PackageArchive::sign(
        signed_package_payload("tui-runner", "2.0.0", &admin),
        &signer,
    )
    .unwrap();
    client.publish_package(&v1).await.unwrap();
    client.publish_package(&v2).await.unwrap();

    let reviewed = client
        .install_package("tui-runner", "=1.0.0")
        .await
        .unwrap();
    app.refresh(&mut client).await.unwrap();
    assert_eq!(app.installed_packages.len(), 1);
    assert_eq!(app.selected_package().unwrap().version, reviewed.version);

    let changed = client
        .install_package("tui-runner", "=2.0.0")
        .await
        .unwrap();
    client
        .rollback_package_exact("tui-runner", reviewed.version.to_string(), reviewed.digest)
        .await
        .expect_err("stale TUI confirmation must fail closed");
    app.refresh(&mut client).await.unwrap();
    assert_eq!(app.selected_package().unwrap().version, changed.version);

    let restored = client
        .rollback_package_exact("tui-runner", changed.version.to_string(), changed.digest)
        .await
        .unwrap();
    assert_eq!(restored.version.to_string(), "1.0.0");
    let agent_id = client.run_installed_package("tui-runner").await.unwrap();
    assert!(!agent_id.is_empty());
    client
        .remove_package_exact("tui-runner", restored.version.to_string(), restored.digest)
        .await
        .unwrap();
    app.refresh(&mut client).await.unwrap();
    assert!(app.installed_packages.is_empty());
    server_task.abort();
}
