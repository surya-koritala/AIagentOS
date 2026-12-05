//! Conversation turns across a server restart, over the wire: a real
//! `SyscallServer`, the `ConversationHub`, the SDK client and a scripted
//! in-process model. The first server runs on its own runtime, which is
//! dropped while a turn is waiting for its client: that is what a process
//! that is stopped looks like to the database. A second server on the same
//! data directory then recovers the turn.

#[allow(dead_code)]
#[path = "../../harness/tests/suite/common.rs"]
mod common;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::{done, json_reply, kernel_at, main_config, main_phase, register, Call, Reply};
use harness_server::{ConversationHub, HubConfig};
use kernel::auth::Role;
use kernel::syscall_server::SyscallServer;
use kernel::AgentKernelImpl;
use serde_json::json;
use starlings_sdk::{
    KernelClient, ServerRequest, ServerRequestAnswer, ServerRequestBody, StopReason, ThreadClient,
    ThreadStartOptions, TurnEvent, TurnItem, TurnMode, TurnOptions, TurnOutcome, TurnStream,
};

type Script = fn(&Call) -> Reply;

struct Server {
    kernel: Arc<AgentKernelImpl>,
    hub: ConversationHub,
    address: SocketAddr,
    _task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Server {
    /// A server on `data`; `recover` puts back the turns of the last run.
    async fn start(data: &Path, script: Script) -> (Self, usize) {
        let kernel = kernel_at(data);
        register(&kernel, script);
        let hub = ConversationHub::install(
            &kernel,
            HubConfig {
                default_provider: common::PROVIDER.into(),
                ..HubConfig::default()
            },
        );
        let recovered = hub.recover().await.unwrap();
        let server = SyscallServer::bind(Arc::clone(&kernel), "127.0.0.1:0")
            .await
            .unwrap();
        let address = server.local_addr().unwrap();
        let task = tokio::spawn(server.serve());
        (
            Self {
                kernel,
                hub,
                address,
                _task: task,
            },
            recovered,
        )
    }

    async fn connect(&self) -> KernelClient {
        KernelClient::connect(self.address).await.unwrap()
    }
}

/// What the first run leaves behind for the test to check after restart.
struct Before {
    thread_id: String,
    turn_id: String,
    request: ServerRequest,
    last_sequence: u64,
    /// User ids created by the first run, when the test needs them.
    users: Vec<String>,
}

/// Run `body` against a fresh server on `data` in a runtime of its own,
/// then drop that runtime with everything on it: listener, connections,
/// the turn's driver and the kernel. Nothing is shut down cleanly.
fn first_run<F>(data: &Path, script: Script, body: F) -> Before
where
    F: for<'a> FnOnce(
            &'a Server,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Before> + 'a>>
        + Send
        + 'static,
{
    let data = data.to_path_buf();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (before, hub) = runtime.block_on(async {
            let (server, recovered) = Server::start(&data, script).await;
            assert_eq!(recovered, 0);
            let before = body(&server).await;
            (before, server.hub.clone())
        });
        runtime.shutdown_timeout(Duration::from_secs(5));
        // An orchestrated thread's orchestrator holds the kernel; a process
        // that exits drops it, and so does this.
        hub.detach();
        before
    })
    .join()
    .unwrap()
}

fn agent_config(workspace: PathBuf) -> kernel::AgentConfig {
    kernel::AgentConfig {
        permission_profile: "elevated".into(),
        ..main_config(workspace)
    }
}

async fn thread_on(server: &Server, workspace: &Path) -> ThreadClient {
    let agent = server
        .kernel
        .create_agent_full(agent_config(workspace.to_path_buf()))
        .await
        .unwrap()
        .id;
    ThreadClient::start(
        server.connect().await,
        server.connect().await,
        ThreadStartOptions {
            agent_id: Some(agent.to_string()),
            title: Some("restart".into()),
            ..ThreadStartOptions::default()
        },
    )
    .await
    .unwrap()
}

async fn next_request(turn: &mut TurnStream) -> ServerRequest {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), turn.next())
            .await
            .expect("the turn stalled")
            .unwrap()
            .expect("the turn ended before raising a request")
        {
            TurnEvent::Item(_) => {}
            TurnEvent::Request(request) => return request,
        }
    }
}

/// Read a turn to its end; `answer` decides each further request.
async fn drive(
    thread: &mut ThreadClient,
    mut turn: TurnStream,
    mut answer: impl FnMut(&ServerRequest) -> bool,
) -> (TurnOutcome, Vec<TurnItem>, Vec<ServerRequest>) {
    let mut items = Vec::new();
    let mut requests = Vec::new();
    while let Some(event) = tokio::time::timeout(Duration::from_secs(30), turn.next())
        .await
        .expect("the turn stalled")
        .unwrap()
    {
        match event {
            TurnEvent::Item(item) => items.push(item),
            TurnEvent::Request(request) => {
                if answer(&request) {
                    thread.approve(&request.request_id).await.unwrap();
                }
                requests.push(request);
            }
        }
    }
    (turn.outcome().cloned().unwrap(), items, requests)
}

/// After the restart: the thread lists the same pending request, and
/// attaching delivers it again with the same id.
async fn reconnect(server: &Server, before: &Before) -> (ThreadClient, TurnStream) {
    let mut thread = ThreadClient::resume(
        server.connect().await,
        server.connect().await,
        before.thread_id.clone(),
    )
    .await
    .unwrap();
    let status = thread.info().turn.clone().expect("the turn is listed");
    assert_eq!(status.turn_id, before.turn_id);
    let pending = &thread.info().pending_requests;
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].request_id, before.request.request_id);
    assert_eq!(pending[0].body, before.request.body);
    let mut turn = thread
        .attach_turn(before.turn_id.clone(), None)
        .await
        .unwrap();
    let again = next_request(&mut turn).await;
    assert_eq!(again.request_id, before.request.request_id);
    assert!(
        turn.last_sequence().unwrap_or(0) >= before.last_sequence,
        "numbering continues from before the restart"
    );
    (thread, turn)
}

// ─── Direct turns ────────────────────────────────────────────────────────────

fn deleting_once(call: &Call) -> Reply {
    match call.round() {
        0 => Reply::Tool("delete_file", json!({"path": "victim.txt"})),
        _ => Reply::Text(format!("results: {}", call.tool_results.join(" | "))),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_tool_approval_survives_a_restart_and_the_turn_continues() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let victim = workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();

    let ws = workspace.clone();
    let before = first_run(&data, deleting_once, move |server| {
        Box::pin(async move {
            let mut thread = thread_on(server, &ws).await;
            let mut turn = thread
                .start_turn("clean up", TurnOptions::interactive())
                .await
                .unwrap();
            let request = next_request(&mut turn).await;
            assert!(matches!(
                request.body,
                ServerRequestBody::ToolApproval { .. }
            ));
            Before {
                thread_id: thread.thread_id().to_string(),
                turn_id: turn.turn_id().to_string(),
                last_sequence: turn.last_sequence().unwrap(),
                request,
                users: Vec::new(),
            }
        })
    });
    assert!(victim.exists(), "nothing ran before the restart");

    let (server, recovered) = Server::start(&data, deleting_once).await;
    assert_eq!(recovered, 1);
    let (mut thread, turn) = reconnect(&server, &before).await;
    // The grant is made now, after the restart, for exactly that call.
    thread.approve(&before.request.request_id).await.unwrap();
    let (outcome, items, more) = drive(&mut thread, turn, |_| false).await;
    assert!(more.is_empty(), "{more:?}");
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(!victim.exists(), "the approved call ran after the restart");
    assert!(items.iter().any(|item| matches!(
        item,
        TurnItem::ToolCallCompleted { name, decision, .. }
            if name == "delete_file" && decision == "allowed"
    )));
    // A second answer to the same request is refused.
    assert!(thread.approve(&before.request.request_id).await.is_err());
    server.hub.shutdown().await;
}

fn asking(call: &Call) -> Reply {
    match call.round() {
        0 => Reply::Tool(
            "ask_user",
            json!({"question": "Tabs or spaces?", "choices": ["tabs", "spaces"]}),
        ),
        _ => Reply::Text(format!(
            "the user said: {}",
            call.tool_results.last().cloned().unwrap_or_default()
        )),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_question_survives_a_restart_and_only_its_owner_may_answer() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    let ws = workspace.clone();
    let before = first_run(&data, asking, move |server| {
        Box::pin(async move {
            // A tenant user starts the turn.
            let kernel = &server.kernel;
            let tenant = kernel.create_tenant("acme").await.unwrap();
            let owner = kernel
                .register_user(&tenant, "owner", "owner@example.test", Role::User)
                .await
                .unwrap();
            let colleague = kernel
                .register_user(&tenant, "colleague", "colleague@example.test", Role::User)
                .await
                .unwrap();
            let agent = kernel
                .create_agent_for_tenant(&tenant, agent_config(ws.clone()))
                .await
                .unwrap()
                .id;
            let connect = || async {
                let mut client = server.connect().await;
                client
                    .authenticate(kernel.issue_api_key(&owner, "owner").await.unwrap())
                    .await
                    .unwrap();
                client
            };
            let mut thread = ThreadClient::start(
                connect().await,
                connect().await,
                ThreadStartOptions {
                    agent_id: Some(agent.to_string()),
                    ..ThreadStartOptions::default()
                },
            )
            .await
            .unwrap();
            let mut turn = thread
                .start_turn("format the file", TurnOptions::interactive())
                .await
                .unwrap();
            let request = next_request(&mut turn).await;
            assert!(matches!(
                request.body,
                ServerRequestBody::UserQuestion { .. }
            ));
            Before {
                thread_id: thread.thread_id().to_string(),
                turn_id: turn.turn_id().to_string(),
                last_sequence: turn.last_sequence().unwrap(),
                request,
                users: vec![owner.clone(), colleague],
            }
        })
    });

    let (server, recovered) = Server::start(&data, asking).await;
    assert_eq!(recovered, 1);
    let as_user = |name: &'static str| {
        let user = before.users[usize::from(name == "colleague")].clone();
        let kernel = Arc::clone(&server.kernel);
        let address = server.address;
        async move {
            let mut client = KernelClient::connect(address).await.unwrap();
            client
                .authenticate(kernel.issue_api_key(&user, name).await.unwrap())
                .await
                .unwrap();
            client
        }
    };
    // The turn's owner survives the restart: another user of the same
    // tenant may not answer.
    let mut colleague = as_user("colleague").await;
    assert!(colleague
        .answer_server_request(
            before.thread_id.clone(),
            before.request.request_id.clone(),
            ServerRequestAnswer::Answer {
                text: "tabs".into()
            },
        )
        .await
        .is_err());
    let mut thread = ThreadClient::resume(
        as_user("owner").await,
        as_user("owner").await,
        before.thread_id.clone(),
    )
    .await
    .unwrap();
    assert_eq!(
        thread.info().pending_requests[0].request_id,
        before.request.request_id
    );
    let turn = thread
        .attach_turn(before.turn_id.clone(), None)
        .await
        .unwrap();
    thread
        .answer_question(&before.request.request_id, "spaces")
        .await
        .unwrap();
    let (outcome, _, _) = drive(&mut thread, turn, |_| false).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(outcome.content.contains("spaces"), "{}", outcome.content);
    server.hub.shutdown().await;
}

fn slow(_: &Call) -> Reply {
    Reply::After(
        Duration::from_secs(600),
        Box::new(Reply::Text("late".into())),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_direct_turn_ends_interrupted_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();

    let ws = workspace.clone();
    let before = first_run(&data, slow, move |server| {
        Box::pin(async move {
            let mut thread = thread_on(server, &ws).await;
            let mut turn = thread
                .start_turn("take your time", TurnOptions::interactive())
                .await
                .unwrap();
            // The turn has started and is waiting on the model.
            let first = tokio::time::timeout(Duration::from_secs(30), turn.next())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                first,
                Some(TurnEvent::Item(TurnItem::TurnStarted { .. }))
            ));
            tokio::time::sleep(Duration::from_millis(200)).await;
            Before {
                thread_id: thread.thread_id().to_string(),
                turn_id: turn.turn_id().to_string(),
                last_sequence: turn.last_sequence().unwrap(),
                request: ServerRequest {
                    request_id: String::new(),
                    thread_id: String::new(),
                    turn_id: String::new(),
                    created_at: String::new(),
                    timeout_ms: 0,
                    on_timeout: starlings_sdk::TimeoutPolicy::Deny,
                    body: ServerRequestBody::UserQuestion {
                        question: String::new(),
                        choices: vec![],
                    },
                },
                users: Vec::new(),
            }
        })
    });

    let (server, recovered) = Server::start(&data, slow).await;
    assert_eq!(recovered, 1);
    let mut thread = ThreadClient::resume(
        server.connect().await,
        server.connect().await,
        before.thread_id.clone(),
    )
    .await
    .unwrap();
    assert!(thread.info().pending_requests.is_empty());
    let turn = thread
        .attach_turn(before.turn_id.clone(), None)
        .await
        .unwrap();
    let (outcome, items, _) = drive(&mut thread, turn, |_| false).await;
    assert_eq!(outcome.stop_reason, StopReason::Interrupted);
    assert!(items.iter().any(|item| matches!(
        item,
        TurnItem::Error { code, retryable: true, .. } if code == "unavailable"
    )));
    // The thread takes a new turn.
    let status = thread.status().await.unwrap().unwrap();
    assert_eq!(status.stop_reason, Some(StopReason::Interrupted));
    server.hub.shutdown().await;
}

// ─── Orchestrated turns ──────────────────────────────────────────────────────

fn delete_step(call: &Call) -> Reply {
    let plan = json!([
        {"id": "s1", "title": "remove the stale file", "detail": "delete victim.txt",
         "role": "implementer", "tools": ["delete_file"], "changing": true},
    ]);
    if call.phase == "define-done" {
        return done(json!([
            {"id": "c1", "description": "the stale file is gone", "kind": "file_absent",
             "verify": "stat victim.txt", "path": "victim.txt"},
        ]));
    }
    if let Some(reply) = main_phase(call, "full", plan) {
        return reply;
    }
    match (call.phase.as_str(), call.round()) {
        ("step s1", 0) => Reply::Tool("delete_file", json!({"path": "victim.txt"})),
        ("step s1", _) => json_reply(json!({
            "status": "done", "summary": format!("result: {}", call.tool_results.join(" | ")),
            "findings": [], "files_touched": ["victim.txt"], "open_questions": [],
        })),
        _ => Reply::Text("plain answer".into()),
    }
}

fn plan_of(request: &ServerRequest) -> (u64, String) {
    match &request.body {
        ServerRequestBody::PlanApproval {
            plan_version,
            digest,
            ..
        } => (*plan_version, digest.clone()),
        other => panic!("expected a plan approval, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_plan_approval_is_asked_again_after_a_restart_and_the_run_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let victim = workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();

    let ws = workspace.clone();
    let before = first_run(&data, delete_step, move |server| {
        Box::pin(async move {
            let mut thread = thread_on(server, &ws).await;
            let mut turn = thread
                .start_turn(
                    "remove the stale file",
                    TurnOptions::interactive().with_mode(TurnMode::Orchestrate),
                )
                .await
                .unwrap();
            let request = next_request(&mut turn).await;
            plan_of(&request);
            Before {
                thread_id: thread.thread_id().to_string(),
                turn_id: turn.turn_id().to_string(),
                last_sequence: turn.last_sequence().unwrap(),
                request,
                users: Vec::new(),
            }
        })
    });
    assert!(victim.exists());

    let (server, recovered) = Server::start(&data, delete_step).await;
    assert_eq!(recovered, 1);
    let (mut thread, turn) = reconnect(&server, &before).await;
    // Same plan, same digest: the approval is given now, after the restart.
    thread.approve(&before.request.request_id).await.unwrap();
    // The worker's delete still needs its own approval.
    let (outcome, _, requests) = drive(&mut thread, turn, |request| {
        matches!(request.body, ServerRequestBody::ToolApproval { .. })
    })
    .await;
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(!victim.exists());
    server.hub.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_approved_plan_is_not_honoured_after_a_restart_mid_execution() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let victim = workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();

    let ws = workspace.clone();
    let before = first_run(&data, delete_step, move |server| {
        Box::pin(async move {
            let mut thread = thread_on(server, &ws).await;
            let mut turn = thread
                .start_turn(
                    "remove the stale file",
                    TurnOptions::interactive().with_mode(TurnMode::Orchestrate),
                )
                .await
                .unwrap();
            let plan = next_request(&mut turn).await;
            thread.approve(&plan.request_id).await.unwrap();
            // Executing: the worker's delete waits for its approval.
            let request = next_request(&mut turn).await;
            assert!(matches!(
                request.body,
                ServerRequestBody::ToolApproval { .. }
            ));
            Before {
                thread_id: thread.thread_id().to_string(),
                turn_id: turn.turn_id().to_string(),
                last_sequence: turn.last_sequence().unwrap(),
                request: plan,
                users: Vec::new(),
            }
        })
    });
    assert!(victim.exists());

    let (server, recovered) = Server::start(&data, delete_step).await;
    assert_eq!(recovered, 1);
    let mut thread = ThreadClient::resume(
        server.connect().await,
        server.connect().await,
        before.thread_id.clone(),
    )
    .await
    .unwrap();
    // The plan approval given before the restart is not honoured: the plan
    // is put to the client again, as a new request.
    let pending = thread.info().pending_requests.clone();
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(plan_of(&pending[0]), plan_of(&before.request));
    assert_ne!(pending[0].request_id, before.request.request_id);
    assert!(victim.exists(), "nothing ran across the restart");
    let turn = thread
        .attach_turn(before.turn_id.clone(), None)
        .await
        .unwrap();
    let (outcome, _, requests) = drive(&mut thread, turn, |_| true).await;
    assert!(requests
        .iter()
        .any(|request| matches!(request.body, ServerRequestBody::PlanApproval { .. })));
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(!victim.exists());
    server.hub.shutdown().await;
}
