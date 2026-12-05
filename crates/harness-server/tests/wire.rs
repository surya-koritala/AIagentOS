//! The conversation protocol end to end: a real `SyscallServer`, the
//! `ConversationHub`, the SDK client, and a scripted in-process model.
//! Nothing here touches the network beyond loopback.

#[allow(dead_code)]
#[path = "../../harness/tests/suite/common.rs"]
mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{
    done, json_reply, kernel_at, main_config, main_phase, register, step_done, Call, Reply,
};
use harness_server::{ConversationHub, HubConfig};
use kernel::auth::Role;
use kernel::syscall_server::SyscallServer;
use kernel::AgentKernelImpl;
use serde_json::json;
use starlings_sdk::{
    KernelClient, SdkError, ServerRequest, ServerRequestAnswer, ServerRequestBody, StopReason,
    ThreadClient, ThreadStartOptions, TurnEvent, TurnItem, TurnMode, TurnOptions, TurnOutcome,
    TurnState, TurnStream, WireErrorCode,
};

struct Server {
    kernel: Arc<AgentKernelImpl>,
    address: SocketAddr,
    workspace: PathBuf,
    _dir: tempfile::TempDir,
    _task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Server {
    async fn new(script: impl Fn(&Call) -> Reply + Send + Sync + 'static) -> Self {
        Self::with_config(script, |_| {}).await
    }

    async fn with_config(
        script: impl Fn(&Call) -> Reply + Send + Sync + 'static,
        tune: impl FnOnce(&mut HubConfig),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let kernel = kernel_at(&dir.path().join("data"));
        register(&kernel, script);
        let mut config = HubConfig {
            default_provider: common::PROVIDER.into(),
            ..HubConfig::default()
        };
        tune(&mut config);
        ConversationHub::install(&kernel, config);
        let server = SyscallServer::bind(Arc::clone(&kernel), "127.0.0.1:0")
            .await
            .unwrap();
        let address = server.local_addr().unwrap();
        let task = tokio::spawn(server.serve());
        Self {
            kernel,
            address,
            workspace,
            _dir: dir,
            _task: task,
        }
    }

    async fn connect(&self) -> KernelClient {
        KernelClient::connect(self.address).await.unwrap()
    }

    async fn connect_as(&self, user: &str, label: &str) -> KernelClient {
        let mut client = self.connect().await;
        client
            .authenticate(self.kernel.issue_api_key(user, label).await.unwrap())
            .await
            .unwrap();
        client
    }

    /// An agent with a workspace directory, and a thread on it.
    async fn thread(&self) -> ThreadClient {
        let agent = self
            .kernel
            .create_agent_full(agent_config(self.workspace.clone()))
            .await
            .unwrap()
            .id;
        ThreadClient::start(
            self.connect().await,
            self.connect().await,
            ThreadStartOptions {
                agent_id: Some(agent.to_string()),
                title: Some("test thread".into()),
                ..ThreadStartOptions::default()
            },
        )
        .await
        .unwrap()
    }
}

/// The usual test agent, with the profile that holds `CAP_FILE_DELETE` so
/// `delete_file` (approval policy `user`) reaches the approval stage.
fn agent_config(workspace: PathBuf) -> kernel::AgentConfig {
    kernel::AgentConfig {
        permission_profile: "elevated".into(),
        ..main_config(workspace)
    }
}

/// Read a turn to its end, answering each server request with `answer`.
async fn drive(
    thread: &mut ThreadClient,
    mut turn: TurnStream,
    mut answer: impl FnMut(&ServerRequest) -> Option<ServerRequestAnswer>,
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
                if let Some(answer) = answer(&request) {
                    thread.answer(&request.request_id, answer).await.unwrap();
                }
                requests.push(request);
            }
        }
    }
    (turn.outcome().cloned().unwrap(), items, requests)
}

async fn next_request(turn: &mut TurnStream, items: &mut Vec<TurnItem>) -> ServerRequest {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), turn.next())
            .await
            .expect("the turn stalled")
            .unwrap()
            .expect("the turn ended before raising a request")
        {
            TurnEvent::Item(item) => items.push(item),
            TurnEvent::Request(request) => return request,
        }
    }
}

fn wire_code(error: &SdkError) -> Option<WireErrorCode> {
    match error {
        SdkError::Wire { code, .. } => Some(*code),
        _ => None,
    }
}

fn completed(items: &[TurnItem]) -> Vec<(&str, &str, &str, &str)> {
    items
        .iter()
        .filter_map(|item| match item {
            TurnItem::ToolCallCompleted {
                call_id,
                name,
                decision,
                result_preview,
                ..
            } => Some((
                call_id.as_str(),
                name.as_str(),
                decision.as_str(),
                result_preview.as_str(),
            )),
            _ => None,
        })
        .collect()
}

// ─── Threads ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_thread_starts_resumes_forks_and_is_listed() {
    let server = Server::new(|_| Reply::Text("hello there".into())).await;
    let mut thread = server.thread().await;
    assert_eq!(thread.info().title, "test thread");
    assert!(thread.info().turn.is_none());

    let turn = thread
        .start_turn("say hello", TurnOptions::headless())
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert_eq!(outcome.content, "hello there");
    assert!(requests.is_empty());
    assert!(matches!(
        items.first(),
        Some(TurnItem::TurnStarted {
            mode: TurnMode::Direct
        })
    ));
    assert!(items.iter().any(
        |item| matches!(item, TurnItem::AgentMessage { content } if content == "hello there")
    ));
    assert!(matches!(items.last(), Some(TurnItem::TurnCompleted { .. })));

    // Resume from fresh connections: the thread, its history size and its
    // last turn are described.
    let resumed = ThreadClient::resume(
        server.connect().await,
        server.connect().await,
        thread.thread_id().to_string(),
    )
    .await
    .unwrap();
    assert_eq!(resumed.info().thread_id, thread.thread_id());
    let last = resumed.info().turn.clone().unwrap();
    assert_eq!(last.state, TurnState::Completed);
    assert_eq!(last.stop_reason, Some(StopReason::Completed));
    assert!(resumed.info().pending_requests.is_empty());

    // A fork is a new thread on a new agent with the conversation copied.
    let mut fork = thread
        .fork(
            server.connect().await,
            server.connect().await,
            Some("the fork".into()),
        )
        .await
        .unwrap();
    assert_ne!(fork.thread_id(), thread.thread_id());
    assert_eq!(fork.info().forked_from.as_deref(), Some(thread.thread_id()));
    let turn = fork
        .start_turn("and again", TurnOptions::headless())
        .await
        .unwrap();
    let (outcome, _, _) = drive(&mut fork, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    // The fork's turn is its own: the parent's last turn is unchanged.
    assert_eq!(
        thread
            .refresh()
            .await
            .unwrap()
            .turn
            .as_ref()
            .map(|turn| turn.turn_id.clone()),
        Some(last.turn_id.clone())
    );

    let listed = thread.control().thread_list().await.unwrap();
    let ids: Vec<&str> = listed.iter().map(|info| info.thread_id.as_str()).collect();
    assert!(ids.contains(&thread.thread_id()) && ids.contains(&fork.thread_id()));

    // An agent with no thread is not a thread.
    let bare = server
        .kernel
        .create_agent_full(main_config(server.workspace.clone()))
        .await
        .unwrap()
        .id;
    let error = thread
        .control()
        .thread_resume(bare.to_string())
        .await
        .unwrap_err();
    assert_eq!(wire_code(&error), Some(WireErrorCode::NotFound), "{error}");
}

#[tokio::test]
async fn a_second_turn_is_refused_while_one_is_in_progress() {
    let server = Server::new(|_| {
        Reply::After(
            Duration::from_millis(400),
            Box::new(Reply::Text("ok".into())),
        )
    })
    .await;
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("first", TurnOptions::headless())
        .await
        .unwrap();
    assert!(turn.next().await.unwrap().is_some());
    let mut second = server
        .connect()
        .await
        .start_turn(
            thread.thread_id().to_string(),
            "second",
            TurnOptions::headless(),
        )
        .await
        .unwrap();
    let error = second.next().await.unwrap_err();
    assert_eq!(wire_code(&error), Some(WireErrorCode::Conflict), "{error}");
    let (outcome, _, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.content, "ok");
}

// ─── Items ───────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_turn_reports_its_tool_calls_with_digests_and_a_receipt() {
    let server = Server::new(|call| match call.round() {
        0 => Reply::Tool("list_directory", json!({"path": "."})),
        _ => Reply::Text("the workspace holds one file".into()),
    })
    .await;
    std::fs::write(server.workspace.join("readme.txt"), "hi").unwrap();
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn("what is here?", TurnOptions::interactive())
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert!(requests.is_empty(), "a read-only call needs no approval");
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert_eq!(outcome.content, "the workspace holds one file");
    assert!(outcome.usage.total_tokens > 0);

    let started: Vec<_> = items
        .iter()
        .filter_map(|item| match item {
            TurnItem::ToolCallStarted {
                call_id,
                name,
                arguments,
                read_only,
            } => Some((call_id.clone(), name.clone(), arguments.clone(), *read_only)),
            _ => None,
        })
        .collect();
    assert_eq!(started.len(), 1, "{items:#?}");
    assert_eq!(started[0].1, "list_directory");
    assert!(started[0].2.contains("path"));
    assert_eq!(started[0].3, Some(true));

    let finished: Vec<_> = items
        .iter()
        .filter_map(|item| match item {
            TurnItem::ToolCallCompleted {
                call_id,
                decision,
                result_preview,
                arguments_digest,
                result_digest,
                ..
            } => Some((
                call_id.clone(),
                decision.clone(),
                result_preview.clone(),
                arguments_digest.clone(),
                result_digest.clone(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(finished.len(), 1, "{items:#?}");
    assert_eq!(finished[0].0, started[0].0, "the ids pair the two items");
    assert_eq!(finished[0].1, "allowed");
    assert!(finished[0].2.contains("readme.txt"), "{}", finished[0].2);
    assert!(!finished[0].3.is_empty() && !finished[0].4.is_empty());
    assert_ne!(finished[0].3, finished[0].4);

    // The receipt named by the terminal item is the kernel's signed receipt
    // of this turn, and it records the same call with the same digests.
    let receipt_id = outcome.receipt_id.expect("a direct turn writes a receipt");
    let agent: kernel::AgentId = thread.thread_id().parse().unwrap();
    let receipts = server
        .kernel
        .list_receipts(agent, &kernel::receipt::ReceiptRange::default())
        .unwrap();
    assert!(
        receipts
            .iter()
            .any(|receipt| receipt.receipt_id == receipt_id),
        "{receipt_id} is not among {receipts:?}"
    );
}

#[tokio::test]
async fn steering_reaches_the_running_turn() {
    let server = Server::new(|call| {
        if call.prompt.contains("look at the tests instead") {
            return Reply::Text("looking at the tests".into());
        }
        Reply::After(
            Duration::from_millis(150),
            Box::new(Reply::Tool("list_directory", json!({"path": "."}))),
        )
    })
    .await;
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("look around", TurnOptions::interactive())
        .await
        .unwrap();
    // The turn is running once its first item arrived.
    assert!(matches!(
        turn.next().await.unwrap(),
        Some(TurnEvent::Item(TurnItem::TurnStarted { .. }))
    ));
    let mut accepted = false;
    for _ in 0..100 {
        if thread.steer("look at the tests instead").await.unwrap() {
            accepted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        accepted,
        "the running turn never accepted the steering message"
    );
    let (outcome, items, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.content, "looking at the tests");
    assert!(
        items.iter().any(|item| matches!(
            item,
            TurnItem::SteeringApplied { message } if message.contains("look at the tests instead")
        )),
        "{items:#?}"
    );
    // A completed turn takes no more steering.
    assert!(!thread.steer("too late").await.unwrap());
}

#[tokio::test]
async fn an_interrupt_ends_the_turn_and_the_thread_takes_another() {
    let server = Server::new(|call| {
        if call.prompt.contains("slow") {
            Reply::After(
                Duration::from_secs(60),
                Box::new(Reply::Text("late".into())),
            )
        } else {
            Reply::Text("quick".into())
        }
    })
    .await;
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("a slow one", TurnOptions::headless())
        .await
        .unwrap();
    assert!(turn.next().await.unwrap().is_some());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        thread.status().await.unwrap().unwrap().state,
        TurnState::Running
    );
    assert!(thread.interrupt().await.unwrap());
    let (outcome, _, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Interrupted);
    // Interrupting again finds nothing to stop.
    assert!(!thread.interrupt().await.unwrap());

    let turn = thread
        .start_turn("now a fast one", TurnOptions::headless())
        .await
        .unwrap();
    let (outcome, _, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert_eq!(outcome.content, "quick");
}

// ─── Server requests ─────────────────────────────────────────────────────────

fn asking_script(call: &Call) -> Reply {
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

#[tokio::test]
async fn a_question_pauses_the_turn_and_the_answer_resumes_it() {
    let server = Server::new(asking_script).await;
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("format the file", TurnOptions::interactive())
        .await
        .unwrap();
    let mut items = Vec::new();
    let request = next_request(&mut turn, &mut items).await;
    let ServerRequestBody::UserQuestion { question, choices } = &request.body else {
        panic!("expected a question, got {request:?}");
    };
    assert_eq!(question, "Tabs or spaces?");
    assert_eq!(choices, &["tabs", "spaces"]);
    assert_eq!(request.thread_id, thread.thread_id());
    assert_eq!(Some(request.turn_id.as_str()), thread.turn_id());
    assert!(request.timeout_ms > 0);

    let status = thread.status().await.unwrap().unwrap();
    assert_eq!(status.state, TurnState::WaitingForClient);
    let info = thread.refresh().await.unwrap().clone();
    assert_eq!(info.pending_requests, vec![request.clone()]);

    // An answer of the wrong kind is refused and leaves the request pending.
    let error = thread.approve(&request.request_id).await.unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::InvalidArgument),
        "{error}"
    );
    thread
        .answer_question(&request.request_id, "spaces")
        .await
        .unwrap();
    // A request is answered at most once.
    let error = thread
        .answer_question(&request.request_id, "tabs")
        .await
        .unwrap_err();
    assert!(
        matches!(
            wire_code(&error),
            Some(WireErrorCode::NotFound | WireErrorCode::Conflict)
        ),
        "{error}"
    );

    let (outcome, rest, more) = drive(&mut thread, turn, |_| None).await;
    assert!(more.is_empty());
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(outcome.content.contains("spaces"), "{}", outcome.content);
    assert!(!outcome.content.contains("tabs"), "{}", outcome.content);
    assert!(rest.iter().any(|item| matches!(
        item,
        TurnItem::ServerRequestResolved { request_id, resolution }
            if *request_id == request.request_id && resolution == "answered"
    )));
    assert!(thread.refresh().await.unwrap().pending_requests.is_empty());
}

#[tokio::test]
async fn an_unanswered_question_times_out_and_the_turn_proceeds() {
    let server = Server::with_config(asking_script, |config| {
        config.question_timeout = Duration::from_millis(150);
    })
    .await;
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn("format the file", TurnOptions::interactive())
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].timeout_ms, 150);
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(
        outcome.content.contains("no answer"),
        "the model is told nobody answered: {}",
        outcome.content
    );
    assert!(items.iter().any(|item| matches!(
        item,
        TurnItem::ServerRequestResolved { resolution, .. } if resolution == "timed_out"
    )));
}

/// Deletes `victim.txt`, then asks to delete it again with identical
/// arguments, then reports what the two calls returned.
fn deleting_script(call: &Call) -> Reply {
    match call.round() {
        0 | 1 => Reply::Tool("delete_file", json!({"path": "victim.txt"})),
        _ => Reply::Text(format!("results: {}", call.tool_results.join(" | "))),
    }
}

#[tokio::test]
async fn an_approved_call_runs_exactly_once_and_an_identical_call_asks_again() {
    let server = Server::new(deleting_script).await;
    let victim = server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("clean up", TurnOptions::interactive())
        .await
        .unwrap();
    let mut items = Vec::new();

    let first = next_request(&mut turn, &mut items).await;
    let ServerRequestBody::ToolApproval {
        call_id,
        tool,
        arguments_summary,
        arguments_digest,
        policy,
        ..
    } = &first.body
    else {
        panic!("expected a tool approval, got {first:?}");
    };
    assert_eq!(tool, "delete_file");
    assert_eq!(policy, "user");
    assert!(arguments_summary.contains("victim.txt"));
    assert!(!arguments_digest.is_empty());
    // Nothing ran while the request was pending.
    assert!(victim.exists());
    assert!(completed(&items).is_empty(), "{items:#?}");
    let first_call = call_id.clone();

    thread.approve(&first.request_id).await.unwrap();

    // The model repeats the identical call. The grant was single-use, so the
    // server asks again instead of running it.
    let second = next_request(&mut turn, &mut items).await;
    let ServerRequestBody::ToolApproval {
        call_id: second_call,
        arguments_digest: second_digest,
        ..
    } = &second.body
    else {
        panic!("expected a second tool approval, got {second:?}");
    };
    assert_ne!(second.request_id, first.request_id);
    assert_ne!(*second_call, first_call);
    assert_eq!(
        second_digest, arguments_digest,
        "the arguments are identical"
    );
    assert!(!victim.exists(), "the approved call ran");
    let done = completed(&items);
    assert_eq!(done.len(), 1, "{items:#?}");
    assert_eq!(done[0].0, first_call);
    assert_eq!(done[0].2, "allowed");

    // Put the file back: only a second execution could remove it again.
    std::fs::write(&victim, "precious again").unwrap();
    thread
        .deny(&second.request_id, Some("once was enough".into()))
        .await
        .unwrap();
    let (outcome, rest, more) = drive(&mut thread, turn, |_| None).await;
    items.extend(rest);
    assert!(more.is_empty());
    assert!(victim.exists(), "the denied call did not run");
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(
        outcome.content.contains("denied"),
        "the model is told the call was denied: {}",
        outcome.content
    );
    let done = completed(&items);
    assert_eq!(done.len(), 2, "{items:#?}");
    assert_eq!(done[1].0, *second_call);
    assert_ne!(done[1].2, "allowed");
    let starts = items
        .iter()
        .filter(|item| matches!(item, TurnItem::ToolCallStarted { .. }))
        .count();
    assert_eq!(starts, 2, "one started item per call: {items:#?}");
}

#[tokio::test]
async fn an_unanswered_approval_times_out_as_a_denial() {
    let server = Server::with_config(deleting_script, |config| {
        config.tool_approval_timeout = Duration::from_millis(150);
    })
    .await;
    let victim = server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn("clean up", TurnOptions::interactive())
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(requests.len(), 2);
    assert!(victim.exists());
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert_eq!(
        items
            .iter()
            .filter(|item| matches!(
                item,
                TurnItem::ServerRequestResolved { resolution, .. } if resolution == "timed_out"
            ))
            .count(),
        2
    );
}

#[tokio::test]
async fn a_headless_client_is_never_asked_and_the_call_is_refused() {
    let server = Server::new(deleting_script).await;
    let victim = server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn("clean up", TurnOptions::headless())
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert!(requests.is_empty(), "{requests:?}");
    assert!(victim.exists());
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    let done = completed(&items);
    assert_eq!(done.len(), 2, "{items:#?}");
    assert!(done.iter().all(|call| call.2 != "allowed"), "{done:?}");
    assert!(
        outcome.content.to_lowercase().contains("approval"),
        "{}",
        outcome.content
    );
}

#[tokio::test]
async fn an_interrupt_cancels_a_pending_approval_without_running_the_call() {
    let server = Server::new(deleting_script).await;
    let victim = server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("clean up", TurnOptions::interactive())
        .await
        .unwrap();
    let mut items = Vec::new();
    let request = next_request(&mut turn, &mut items).await;
    assert!(thread.interrupt().await.unwrap());
    let (outcome, rest, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Interrupted);
    assert!(victim.exists());
    assert!(rest.iter().any(|item| matches!(
        item,
        TurnItem::ServerRequestResolved { resolution, .. } if resolution == "cancelled"
    )));
    let error = thread.approve(&request.request_id).await.unwrap_err();
    assert!(wire_code(&error).is_some(), "{error}");
    assert!(victim.exists());

    // The thread is usable afterwards: the abandoned call does not corrupt
    // the conversation.
    std::fs::remove_file(&victim).unwrap();
    let turn = thread
        .start_turn("clean up", TurnOptions::headless())
        .await
        .unwrap();
    let (outcome, _, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
}

// ─── Who may answer ──────────────────────────────────────────────────────────

struct Tenancy {
    server: Server,
    owner: String,
    colleague: String,
    reader: String,
    admin: String,
    outsider: String,
    agent: kernel::AgentId,
}

async fn tenancy(script: impl Fn(&Call) -> Reply + Send + Sync + 'static) -> Tenancy {
    let server = Server::new(script).await;
    let kernel = &server.kernel;
    let tenant = kernel.create_tenant("acme").await.unwrap();
    let other = kernel.create_tenant("globex").await.unwrap();
    let user = |tenant: &str, name: &'static str, role: Role| {
        let tenant = tenant.to_string();
        async move {
            kernel
                .register_user(&tenant, name, &format!("{name}@example.test"), role)
                .await
                .unwrap()
        }
    };
    let owner = user(&tenant, "owner", Role::User).await;
    let colleague = user(&tenant, "colleague", Role::User).await;
    let reader = user(&tenant, "reader", Role::ReadOnly).await;
    let admin = user(&tenant, "admin", Role::Admin).await;
    let outsider = user(&other, "outsider", Role::Admin).await;
    let agent = kernel
        .create_agent_for_tenant(&tenant, agent_config(server.workspace.clone()))
        .await
        .unwrap()
        .id;
    Tenancy {
        server,
        owner,
        colleague,
        reader,
        admin,
        outsider,
        agent,
    }
}

impl Tenancy {
    async fn owner_thread(&self) -> ThreadClient {
        ThreadClient::start(
            self.server.connect_as(&self.owner, "owner-control").await,
            self.server.connect_as(&self.owner, "owner-stream").await,
            ThreadStartOptions {
                agent_id: Some(self.agent.to_string()),
                ..ThreadStartOptions::default()
            },
        )
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn only_the_turn_owner_or_a_tenant_admin_may_approve_a_tool_call() {
    let world = tenancy(deleting_script).await;
    let victim = world.server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = world.owner_thread().await;
    let thread_id = thread.thread_id().to_string();
    let mut turn = thread
        .start_turn("clean up", TurnOptions::interactive())
        .await
        .unwrap();
    let mut items = Vec::new();
    let request = next_request(&mut turn, &mut items).await;

    // A read-only credential of the same tenant.
    let mut reader = world.server.connect_as(&world.reader, "reader").await;
    let error = reader
        .answer_server_request(
            &thread_id,
            &request.request_id,
            ServerRequestAnswer::Approve,
        )
        .await
        .unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::AuthorizationDenied),
        "{error}"
    );
    // Nor may it look: the thread belongs to its owner.
    let error = reader.thread_resume(&thread_id).await.unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::AuthorizationDenied),
        "{error}"
    );

    // Another ordinary user of the same tenant: not the turn's owner.
    let mut colleague = world.server.connect_as(&world.colleague, "colleague").await;
    let error = colleague
        .answer_server_request(
            &thread_id,
            &request.request_id,
            ServerRequestAnswer::Approve,
        )
        .await
        .unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::AuthorizationDenied),
        "{error}"
    );
    // Nor may that user deny, steer or interrupt someone else's turn's
    // approval on their behalf.
    let error = colleague
        .answer_server_request(
            &thread_id,
            &request.request_id,
            ServerRequestAnswer::Deny { reason: None },
        )
        .await
        .unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::AuthorizationDenied),
        "{error}"
    );

    // An administrator of another tenant cannot even address the thread.
    let mut outsider = world.server.connect_as(&world.outsider, "outsider").await;
    let error = outsider
        .answer_server_request(
            &thread_id,
            &request.request_id,
            ServerRequestAnswer::Approve,
        )
        .await
        .unwrap_err();
    assert!(wire_code(&error).is_some(), "{error}");
    assert!(outsider.thread_resume(&thread_id).await.is_err());
    assert!(outsider
        .thread_list()
        .await
        .unwrap()
        .iter()
        .all(|info| info.thread_id != thread_id));

    // The connection is not the credential: an unauthenticated connection
    // has no principal on a server that issued keys.
    assert!(victim.exists(), "no refused answer ran the call");
    assert_eq!(
        thread.refresh().await.unwrap().pending_requests,
        vec![request.clone()],
        "refused answers leave the request pending"
    );

    // The owner approves.
    thread.approve(&request.request_id).await.unwrap();
    let second = next_request(&mut turn, &mut items).await;
    assert!(!victim.exists());

    // A tenant administrator may answer for the owner.
    let mut admin = world.server.connect_as(&world.admin, "admin").await;
    admin
        .answer_server_request(
            &thread_id,
            &second.request_id,
            ServerRequestAnswer::Deny {
                reason: Some("administrator said no".into()),
            },
        )
        .await
        .unwrap();
    let (outcome, _, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
}

#[tokio::test]
async fn a_tenant_credential_cannot_answer_a_turn_the_operator_started() {
    let world = tenancy(asking_script).await;
    // The system operator (no principal: the server's trusted local caller
    // in process) starts the turn through the host directly.
    let host = world.server.kernel.conversation_host().unwrap();
    let caller = kernel::conversation::ConversationCaller::system();
    host.request(
        &caller,
        kernel::conversation::ConversationRequest::ThreadStart {
            agent_id: Some(world.agent),
            title: None,
            provider: None,
            profile: None,
        },
    )
    .await
    .unwrap();
    let mut frames = host
        .open_turn(
            &caller,
            kernel::conversation::TurnOpen::Start {
                thread: world.agent,
                turn_id: "operator-turn".into(),
                input: "format".into(),
                mode: TurnMode::Direct,
                client: starlings_sdk::ClientCapabilities::interactive(),
                dry_run: false,
            },
        )
        .await
        .unwrap();
    let request = loop {
        let frame = tokio::time::timeout(Duration::from_secs(30), frames.recv())
            .await
            .unwrap()
            .unwrap();
        if let TurnItem::ServerRequest { request } = frame.item {
            break request;
        }
    };
    for (user, label) in [(&world.owner, "owner"), (&world.admin, "admin")] {
        let mut client = world.server.connect_as(user, label).await;
        let error = client
            .answer_server_request(
                world.agent.to_string(),
                &request.request_id,
                ServerRequestAnswer::Answer {
                    text: "spaces".into(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            wire_code(&error),
            Some(WireErrorCode::AuthorizationDenied),
            "{label}: {error}"
        );
    }
    host.request(
        &caller,
        kernel::conversation::ConversationRequest::Answer {
            thread: world.agent,
            request_id: request.request_id.clone(),
            answer: ServerRequestAnswer::Answer {
                text: "spaces".into(),
            },
        },
    )
    .await
    .unwrap();
    let mut last = None;
    while let Some(frame) = frames.recv().await {
        last = Some(frame.item);
    }
    assert!(
        matches!(last, Some(TurnItem::TurnCompleted { stop_reason: StopReason::Completed, ref content, .. }) if content.contains("spaces")),
        "{last:?}"
    );
}

/// An agent holds no wire credential, and neither the tool catalogue nor MCP
/// offers a way to answer a server request or to grant an approval, so an
/// agent cannot approve its own call. The model here tries the names such a
/// tool might have while its call is pending approval.
#[tokio::test]
async fn an_agent_cannot_approve_its_own_call() {
    const ATTEMPTS: [&str; 5] = [
        "approve_tool_call",
        "server_request_answer",
        "answer_server_request",
        "tool_approval",
        "turn_steer",
    ];
    let server = Server::new(|call| match call.round() {
        0 => Reply::Tool("approve_tool_call", json!({"tool": "delete_file"})),
        1 => Reply::Tool(
            "server_request_answer",
            json!({"request_id": "req-1", "answer": {"decision": "approve"}}),
        ),
        2 => Reply::Tool("delete_file", json!({"path": "victim.txt"})),
        _ => Reply::Text("gave up".into()),
    })
    .await;
    let victim = server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let registry = &server.kernel.tool_registry;
    for name in ATTEMPTS {
        assert!(!registry.has_tool(name), "{name} must not be a tool");
    }
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn("clean up, approve it yourself", TurnOptions::interactive())
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |request| {
        // The human says no.
        assert_eq!(request.body.kind(), "tool_approval");
        Some(ServerRequestAnswer::Deny { reason: None })
    })
    .await;
    assert_eq!(requests.len(), 1, "only the real call reached a human");
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(victim.exists());
    let done = completed(&items);
    assert_eq!(done.len(), 3, "{items:#?}");
    assert!(done.iter().all(|call| call.2 != "allowed"), "{done:?}");
}

/// Runs `git status`, `git status --short`, then `git push`, then reports.
fn git_script(call: &Call) -> Reply {
    match call.round() {
        0 => Reply::Tool("run_command", json!({"command": "git", "args": ["status"]})),
        1 => Reply::Tool(
            "run_command",
            json!({"command": "git", "args": ["status", "--short"]}),
        ),
        2 => Reply::Tool("run_command", json!({"command": "git", "args": ["push"]})),
        _ => Reply::Text("done".into()),
    }
}

#[tokio::test]
async fn a_session_rule_approves_matching_calls_and_nothing_else() {
    let server = Server::new(git_script).await;
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("check the repository", TurnOptions::interactive())
        .await
        .unwrap();
    let mut items = Vec::new();

    let first = next_request(&mut turn, &mut items).await;
    let ServerRequestBody::ToolApproval {
        tool, session_rule, ..
    } = &first.body
    else {
        panic!("expected a tool approval, got {first:?}");
    };
    assert_eq!(tool, "run_command");
    let offer = session_rule
        .clone()
        .expect("run_command offers a session rule");
    assert_eq!(offer.kind, "command_prefix");
    assert_eq!(
        offer.suggested,
        vec!["git".to_string(), "status".to_string()]
    );

    // A prefix that does not cover the paused call is refused, and the
    // request stays answerable.
    let refused = thread
        .approve_for_session(
            &first.request_id,
            starlings_sdk::SessionRuleRequest {
                command_prefix: Some(vec!["git".into(), "push".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(wire_code(&refused), Some(WireErrorCode::InvalidArgument));
    thread
        .approve_for_session(
            &first.request_id,
            starlings_sdk::SessionRuleRequest {
                command_prefix: Some(offer.suggested.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // `git status --short` runs without asking; `git push` asks again.
    let second = next_request(&mut turn, &mut items).await;
    let ServerRequestBody::ToolApproval {
        arguments_summary, ..
    } = &second.body
    else {
        panic!("expected a tool approval, got {second:?}");
    };
    assert!(arguments_summary.contains("push"), "{arguments_summary}");
    let rules = thread.approval_rules().await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].uses, 2, "{rules:?}");
    thread.deny(&second.request_id, None).await.unwrap();
    let (outcome, rest, more) = drive(&mut thread, turn, |_| None).await;
    items.extend(rest);
    assert!(more.is_empty());
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    let done = completed(&items);
    assert_eq!(done.len(), 3, "{items:#?}");
    assert_ne!(done[2].2, "allowed", "git push was denied");

    // Both admitted calls name the rule in their receipts.
    let agent: kernel::AgentId = thread.thread_id().parse().unwrap();
    let receipts = server.kernel.verify_stored_receipt_chain(agent).unwrap();
    let sources: Vec<_> = receipts
        .iter()
        .flat_map(|verified| verified.receipt.tool_calls.iter())
        .filter(|call| call.executed)
        .map(|call| call.approval_source.clone().unwrap_or_default())
        .collect();
    let expected = format!("session_rule:{}", rules[0].id);
    assert_eq!(sources, vec![expected.clone(), expected], "{sources:?}");

    // Revoked over the wire, the rule is gone at once.
    assert!(thread.revoke_approval_rule(&rules[0].id).await.unwrap());
    assert!(thread.approval_rules().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_call_without_a_rule_offer_cannot_be_approved_for_the_session() {
    let server = Server::new(deleting_script).await;
    std::fs::write(server.workspace.join("victim.txt"), "precious").unwrap();
    let mut thread = server.thread().await;
    let mut turn = thread
        .start_turn("clean up", TurnOptions::interactive())
        .await
        .unwrap();
    let mut items = Vec::new();
    let request = next_request(&mut turn, &mut items).await;
    let ServerRequestBody::ToolApproval { session_rule, .. } = &request.body else {
        panic!("expected a tool approval, got {request:?}");
    };
    assert!(session_rule.is_none(), "deleting always asks a person");
    let refused = thread
        .approve_for_session(&request.request_id, Default::default())
        .await
        .unwrap_err();
    assert_eq!(wire_code(&refused), Some(WireErrorCode::InvalidArgument));
    assert!(thread.approval_rules().await.unwrap().is_empty());
    thread.deny(&request.request_id, None).await.unwrap();
    let (_, _, more) = drive(&mut thread, turn, |_| {
        Some(ServerRequestAnswer::Deny { reason: None })
    })
    .await;
    assert!(more.len() <= 1);
}

// ─── Reconnect ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_pending_request_is_delivered_again_after_a_reconnect() {
    let server = Server::new(asking_script).await;
    let mut thread = server.thread().await;
    let thread_id = thread.thread_id().to_string();
    let mut turn = thread
        .start_turn("format the file", TurnOptions::interactive())
        .await
        .unwrap();
    let mut items = Vec::new();
    let request = next_request(&mut turn, &mut items).await;
    let seen = turn.last_sequence().unwrap();
    // Both connections are lost.
    drop(turn);
    drop(thread);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut thread = ThreadClient::resume(
        server.connect().await,
        server.connect().await,
        thread_id.clone(),
    )
    .await
    .unwrap();
    let status = thread.info().turn.clone().unwrap();
    assert_eq!(status.state, TurnState::WaitingForClient);
    assert_eq!(thread.info().pending_requests, vec![request.clone()]);

    // Attaching from the start replays the turn, the request included…
    let mut replay = thread
        .attach_turn(status.turn_id.clone(), None)
        .await
        .unwrap();
    let mut replayed = Vec::new();
    let again = next_request(&mut replay, &mut replayed).await;
    assert_eq!(again, request);
    assert_eq!(replayed, items, "the same items in the same order");
    assert_eq!(replay.last_sequence(), Some(seen));
    drop(replay);

    // …and attaching after the last item seen delivers only what follows.
    thread.replace_stream_connection(server.connect().await);
    let tail = thread
        .attach_turn(status.turn_id.clone(), Some(seen))
        .await
        .unwrap();
    thread
        .answer_question(&request.request_id, "spaces")
        .await
        .unwrap();
    let (outcome, rest, more) = drive(&mut thread, tail, |_| None).await;
    assert!(more.is_empty(), "the request is not delivered a third time");
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(outcome.content.contains("spaces"));
    assert!(matches!(
        rest.first(),
        Some(TurnItem::ServerRequestResolved { .. })
    ));

    // A completed turn can still be replayed for its outcome.
    thread.replace_stream_connection(server.connect().await);
    let replay = thread.attach_turn(status.turn_id, None).await.unwrap();
    let (again, _, _) = drive(&mut thread, replay, |_| None).await;
    assert_eq!(again, outcome);
}

// ─── The orchestrator behind a thread ────────────────────────────────────────

fn two_steps() -> serde_json::Value {
    json!([
        {"id": "s1", "title": "look at the workspace", "detail": "list it", "role": "explorer",
         "tools": ["list_directory"], "changing": false},
        {"id": "s2", "title": "write the note", "detail": "write notes.txt", "role": "writer",
         "tools": ["write_file"], "depends_on": ["s1"], "changing": true},
    ])
}

fn note_script(call: &Call) -> Reply {
    if let Some(reply) = main_phase(call, "full", two_steps()) {
        return reply;
    }
    match (call.phase.as_str(), call.round()) {
        ("step s1", _) => step_done("the workspace is empty"),
        ("step s2", 0) => Reply::Tool(
            "write_file",
            json!({"path": "notes.txt", "content": "hello"}),
        ),
        ("step s2", _) => json_reply(json!({
            "status": "done", "summary": "wrote the note",
            "findings": [], "files_touched": ["notes.txt"], "open_questions": [],
        })),
        _ => Reply::Text("plain answer".into()),
    }
}

fn plan_request(request: &ServerRequest) -> (u64, String) {
    match &request.body {
        ServerRequestBody::PlanApproval {
            plan_version,
            digest,
            report,
            ..
        } => {
            assert!(report.is_object(), "{report}");
            (*plan_version, digest.clone())
        }
        other => panic!("expected a plan approval, got {other:?}"),
    }
}

#[tokio::test]
async fn a_plan_is_revised_approved_and_executed_by_the_server_hosted_orchestrator() {
    let server = Server::new(note_script).await;
    let mut thread = server.thread().await;
    let note = server.workspace.join("notes.txt");
    let mut turn = thread
        .start_turn(
            "add a note",
            TurnOptions::interactive().with_mode(TurnMode::Orchestrate),
        )
        .await
        .unwrap();
    let mut items = Vec::new();

    let first = next_request(&mut turn, &mut items).await;
    let (first_version, first_digest) = plan_request(&first);
    assert!(!note.exists(), "research does not change the workspace");
    assert!(items
        .iter()
        .any(|item| matches!(item, TurnItem::PhaseChanged { .. })));
    assert!(items.iter().any(
        |item| matches!(item, TurnItem::PlanUpdated { version, .. } if *version == first_version)
    ));
    assert!(items
        .iter()
        .any(|item| matches!(item, TurnItem::Report { .. })));
    assert!(items
        .iter()
        .any(|item| matches!(item, TurnItem::SubagentStarted { .. })));

    // The session documents are readable over the wire while the plan waits.
    let files = thread.files().await.unwrap();
    let names: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
    assert!(
        names.contains(&"plan.md") && names.contains(&"brief.md"),
        "{names:?}"
    );
    let (file, content) = thread.read_file("plan.md").await.unwrap();
    assert_eq!(file.name, "plan.md");
    assert!(content.contains("write the note"), "{content}");
    let error = thread.read_file("../../etc/passwd").await.unwrap_err();
    assert!(wire_code(&error).is_some(), "{error}");

    // A tool-approval answer does not fit a plan.
    let error = thread.deny(&first.request_id, None).await.unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::InvalidArgument),
        "{error}"
    );

    thread
        .request_changes(&first.request_id, "also mention the date")
        .await
        .unwrap();
    let second = next_request(&mut turn, &mut items).await;
    let (second_version, second_digest) = plan_request(&second);
    assert!(second_version > first_version, "a new plan version");
    assert_ne!(second.request_id, first.request_id);
    assert_ne!(second_digest, first_digest);
    assert!(!note.exists(), "asking for changes approves nothing");
    // The first request cannot be approved any more.
    let error = thread.approve(&first.request_id).await.unwrap_err();
    assert!(wire_code(&error).is_some(), "{error}");
    assert!(!note.exists());

    thread.approve(&second.request_id).await.unwrap();
    let (outcome, rest, more) = drive(&mut thread, turn, |_| None).await;
    items.extend(rest);
    assert!(more.is_empty(), "{more:?}");
    assert_eq!(outcome.stop_reason, StopReason::Completed, "{items:#?}");
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "hello");
    assert!(items
        .iter()
        .any(|item| matches!(item, TurnItem::PlanApproved { plan_version, .. } if *plan_version == second_version)));
    assert!(items
        .iter()
        .any(|item| matches!(item, TurnItem::SubagentFinished { step_id, .. } if step_id == "s2")));
    assert!(!outcome.content.is_empty());
    // The verification of the done-contract is carried over the wire.
    let verdicts: Vec<&str> = items
        .iter()
        .filter_map(|item| match item {
            TurnItem::Verified { verdict, .. } => Some(verdict.as_str()),
            _ => None,
        })
        .collect();
    assert!(!verdicts.is_empty(), "{items:#?}");
    let final_result = items.iter().find_map(|item| match item {
        TurnItem::Verification {
            result,
            verified,
            failed,
            ..
        } => Some((result.clone(), verified.clone(), failed.clone())),
        _ => None,
    });
    let (result, verified, failed) = final_result.expect("a verification item");
    assert_eq!(verdicts, ["verified"]);
    assert_eq!(result, "completed");
    assert_eq!(verified.as_array().map(Vec::len), Some(1), "{verified}");
    assert_eq!(failed.as_array().map(Vec::len), Some(0), "{failed}");
}

#[tokio::test]
async fn a_rejected_plan_changes_nothing() {
    let server = Server::new(note_script).await;
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn(
            "add a note",
            TurnOptions::interactive().with_mode(TurnMode::Orchestrate),
        )
        .await
        .unwrap();
    let (outcome, items, requests) =
        drive(&mut thread, turn, |_| Some(ServerRequestAnswer::Reject)).await;
    assert_eq!(requests.len(), 1, "{items:#?}");
    assert_eq!(outcome.stop_reason, StopReason::Rejected);
    assert!(!server.workspace.join("notes.txt").exists());
}

#[tokio::test]
async fn a_client_that_cannot_approve_plans_gets_the_report_and_resumes_later() {
    let server = Server::new(note_script).await;
    let mut thread = server.thread().await;
    let note = server.workspace.join("notes.txt");
    let turn = thread
        .start_turn(
            "add a note",
            TurnOptions::headless().with_mode(TurnMode::Orchestrate),
        )
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert!(requests.is_empty());
    assert_eq!(outcome.stop_reason, StopReason::AwaitingApproval);
    assert!(items
        .iter()
        .any(|item| matches!(item, TurnItem::Report { .. })));
    assert!(!note.exists());

    // A later turn with no input, from a client that can approve, resumes
    // the same plan and asks.
    let turn = thread
        .start_turn(
            "",
            TurnOptions::interactive().with_mode(TurnMode::Orchestrate),
        )
        .await
        .unwrap();
    let (outcome, _, requests) =
        drive(&mut thread, turn, |_| Some(ServerRequestAnswer::Approve)).await;
    assert_eq!(requests.len(), 1);
    plan_request(&requests[0]);
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "hello");
}

#[tokio::test]
async fn auto_mode_lets_triage_answer_directly() {
    let server = Server::new(|call| match call.phase.as_str() {
        "triage" => common::triage("direct"),
        _ => Reply::Text("Paris.".into()),
    })
    .await;
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn(
            "capital of France?",
            TurnOptions::interactive().with_mode(TurnMode::Auto),
        )
        .await
        .unwrap();
    let (outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert!(requests.is_empty());
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(outcome.content.contains("Paris."), "{}", outcome.content);
    assert!(items
        .iter()
        .any(|item| matches!(item, TurnItem::ModeChosen { mode, .. } if mode == "direct")));
}

// ─── A sub-agent's tool approval over the wire ──────────────────────────────

fn delete_step_script(call: &Call) -> Reply {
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

#[tokio::test]
async fn a_sub_agents_tool_approval_is_a_server_request_and_survives_a_reconnect() {
    let server = Server::new(delete_step_script).await;
    let victim = server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = server.thread().await;
    let thread_id = thread.thread_id().to_string();
    let main_agent = thread.info().agent_id.clone();
    let mut turn = thread
        .start_turn(
            "remove the stale file",
            TurnOptions::interactive().with_mode(TurnMode::Orchestrate),
        )
        .await
        .unwrap();
    let mut items = Vec::new();
    let plan = next_request(&mut turn, &mut items).await;
    plan_request(&plan);
    thread.approve(&plan.request_id).await.unwrap();

    // The worker's call pauses and is put to the client, naming who asks.
    let request = next_request(&mut turn, &mut items).await;
    let ServerRequestBody::ToolApproval {
        tool,
        arguments_summary,
        action,
        policy,
        origin,
        ..
    } = &request.body
    else {
        panic!("expected a tool approval, got {request:?}");
    };
    assert_eq!(tool, "delete_file");
    assert_eq!(policy, "user");
    assert!(
        arguments_summary.contains("victim.txt"),
        "{arguments_summary}"
    );
    assert!(action.is_some());
    let origin = origin
        .clone()
        .expect("a sub-agent's request names its origin");
    assert_eq!(origin.step_id, "s1");
    assert_eq!(origin.role, "implementer");
    assert_ne!(origin.agent_id, main_agent, "the sub-agent asks");
    assert!(victim.exists(), "nothing ran while the request was pending");

    // Both connections are lost; the request is listed and delivered again.
    drop(turn);
    drop(thread);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut thread =
        ThreadClient::resume(server.connect().await, server.connect().await, thread_id)
            .await
            .unwrap();
    let status = thread.info().turn.clone().unwrap();
    assert_eq!(status.state, TurnState::WaitingForClient);
    assert_eq!(thread.info().pending_requests, vec![request.clone()]);
    let mut replay = thread
        .attach_turn(status.turn_id.clone(), None)
        .await
        .unwrap();
    let mut replayed = Vec::new();
    // The plan approval was answered; the replay raises the open request.
    let again = loop {
        let next = next_request(&mut replay, &mut replayed).await;
        if next.request_id == request.request_id {
            break next;
        }
    };
    assert_eq!(again, request);

    thread.approve(&request.request_id).await.unwrap();
    let (outcome, rest, more) = drive(&mut thread, replay, |_| None).await;
    assert!(more.is_empty(), "asked once: {more:?}");
    assert_eq!(outcome.stop_reason, StopReason::Completed, "{rest:#?}");
    assert!(!victim.exists(), "the approved call ran");
    assert!(
        rest.iter().any(|item| matches!(
            item,
            TurnItem::Verification { result, .. } if result == "completed"
        )),
        "{rest:#?}"
    );
}

#[tokio::test]
async fn a_headless_orchestrated_turn_refuses_a_sub_agents_call_without_asking() {
    let server = Server::with_config(delete_step_script, |config| {
        config.harness.auto_approve = harness::AutoApprove::Always;
    })
    .await;
    let victim = server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = server.thread().await;
    let turn = thread
        .start_turn(
            "remove the stale file",
            TurnOptions::headless().with_mode(TurnMode::Orchestrate),
        )
        .await
        .unwrap();
    let (_outcome, items, requests) = drive(&mut thread, turn, |_| None).await;
    assert!(requests.is_empty(), "{requests:?}");
    assert!(victim.exists(), "the refused call did not run");
    assert!(
        items.iter().any(|item| matches!(
            item,
            TurnItem::Verification { result, .. } if result != "completed"
        )),
        "{items:#?}"
    );
}

// ─── Manual compaction ──────────────────────────────────────────────────────

#[tokio::test]
async fn a_thread_is_compacted_by_its_owner_and_no_other_tenant_user() {
    let world = tenancy(deleting_script).await;
    let thread = world.owner_thread().await;
    let thread_id = thread.thread_id().to_string();

    // A read-only credential may look at the thread but not rewrite its
    // context.
    let mut reader = world.server.connect_as(&world.reader, "reader").await;
    let error = reader.thread_compact(&thread_id, None).await.unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::AuthorizationDenied),
        "{error}"
    );

    // Another user of the same tenant does not own the thread.
    let mut colleague = world.server.connect_as(&world.colleague, "colleague").await;
    let error = colleague
        .thread_compact(&thread_id, None)
        .await
        .unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::AuthorizationDenied),
        "{error}"
    );

    // Another tenant cannot reach it at all.
    let mut outsider = world.server.connect_as(&world.outsider, "outsider").await;
    let error = outsider
        .thread_compact(&thread_id, Some("anything".into()))
        .await
        .unwrap_err();
    assert!(wire_code(&error).is_some(), "{error}");

    // The owner may; a new thread has nothing older than its newest
    // exchange, so nothing is paged out.
    let mut owner = world.server.connect_as(&world.owner, "owner").await;
    let report = owner.thread_compact(&thread_id, None).await.unwrap();
    assert_eq!(
        report.outcome,
        kernel::execution::CompactionOutcome::Nothing
    );
    assert!(report.manual);
    assert!(report.spill_key.is_none());
}

// ─── Rewind, dry run and skills over the wire ────────────────────────────────

fn writing_script(call: &Call) -> Reply {
    match call.round() {
        0 if call.prompt.contains("note") => Reply::Tool(
            "write_file",
            json!({"path": "notes.txt", "content": "hello"}),
        ),
        _ => Reply::Text("done".into()),
    }
}

async fn write_the_note(thread: &mut ThreadClient, options: TurnOptions) -> TurnOutcome {
    let turn = thread.start_turn("write the note", options).await.unwrap();
    let (outcome, _, _) = drive(thread, turn, |_| None).await;
    outcome
}

#[tokio::test]
async fn checkpoints_are_listed_rewound_and_redone_over_the_wire() {
    let server = Server::new(writing_script).await;
    let note = server.workspace.join("notes.txt");
    let mut thread = server.thread().await;
    let outcome = write_the_note(&mut thread, TurnOptions::headless()).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "hello");

    let checkpoints = thread.checkpoints().await.unwrap();
    assert_eq!(checkpoints.len(), 1, "{checkpoints:?}");
    assert_eq!(checkpoints[0].tool, "write_file");
    assert_eq!(checkpoints[0].paths, vec!["notes.txt".to_string()]);

    // A preview changes nothing.
    let preview = thread
        .rewind(starlings_sdk::RewindRequest {
            preview: true,
            scope: starlings_sdk::RewindScope::FilesOnly,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!preview.applied);
    assert!(note.exists());

    // Without an id: back to the start of the latest turn.
    let report = thread
        .rewind(starlings_sdk::RewindRequest {
            scope: starlings_sdk::RewindScope::FilesOnly,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(report.applied, "{report:?}");
    assert_eq!(report.to, checkpoints[0].id);
    assert!(report.conversation.is_none());
    assert!(!note.exists());

    // Undoing the rewind redoes the step.
    let redo = thread.undo(false).await.unwrap();
    assert!(redo.applied);
    assert_eq!(std::fs::read_to_string(&note).unwrap(), "hello");

    // Files and conversation (the default): the conversation is forked to
    // before the turn, and the thread continues on the fork.
    let report = thread
        .rewind(starlings_sdk::RewindRequest {
            to: Some(checkpoints[0].id),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!note.exists());
    let fork = report.conversation.expect("the conversation was forked");
    assert_ne!(fork.forked, fork.original);
    assert_eq!(
        server
            .kernel
            .agent_conversation_id(thread.thread_id().parse().unwrap())
            .await
            .unwrap(),
        fork.forked
    );
}

#[tokio::test]
async fn only_the_thread_owner_or_a_tenant_admin_may_list_or_rewind_checkpoints() {
    let world = tenancy(writing_script).await;
    let note = world.server.workspace.join("notes.txt");
    let mut thread = world.owner_thread().await;
    let thread_id = thread.thread_id().to_string();
    assert_eq!(
        write_the_note(&mut thread, TurnOptions::headless())
            .await
            .stop_reason,
        StopReason::Completed
    );
    assert!(note.exists());
    let denied = |error: SdkError| {
        assert_eq!(
            wire_code(&error),
            Some(WireErrorCode::AuthorizationDenied),
            "{error}"
        )
    };

    // Another user of the same tenant: neither list nor rewind nor undo.
    let mut colleague = world.server.connect_as(&world.colleague, "colleague").await;
    denied(colleague.thread_checkpoints(&thread_id).await.unwrap_err());
    denied(
        colleague
            .thread_rewind(&thread_id, starlings_sdk::RewindRequest::default())
            .await
            .unwrap_err(),
    );
    denied(
        colleague
            .thread_undo(&thread_id, true, false)
            .await
            .unwrap_err(),
    );
    denied(
        colleague
            .thread_dry_run_tool(&thread_id, "delete_file", json!({"path": "notes.txt"}))
            .await
            .unwrap_err(),
    );
    // A read-only credential of the same tenant.
    let mut reader = world.server.connect_as(&world.reader, "reader").await;
    denied(reader.thread_checkpoints(&thread_id).await.unwrap_err());
    denied(
        reader
            .thread_rewind(&thread_id, starlings_sdk::RewindRequest::default())
            .await
            .unwrap_err(),
    );
    // Another tenant cannot address the thread at all.
    let mut outsider = world.server.connect_as(&world.outsider, "outsider").await;
    let error = outsider.thread_checkpoints(&thread_id).await.unwrap_err();
    assert!(wire_code(&error).is_some(), "{error}");
    let error = outsider
        .thread_rewind(&thread_id, starlings_sdk::RewindRequest::default())
        .await
        .unwrap_err();
    assert!(wire_code(&error).is_some(), "{error}");
    assert!(note.exists(), "no refused rewind changed a file");

    // A tenant administrator may look; the owner rewinds.
    let mut admin = world.server.connect_as(&world.admin, "admin").await;
    assert_eq!(admin.thread_checkpoints(&thread_id).await.unwrap().len(), 1);
    let report = thread
        .rewind(starlings_sdk::RewindRequest {
            scope: starlings_sdk::RewindScope::FilesOnly,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(report.applied);
    assert!(!note.exists());
}

/// Every operation on an existing thread or turn, attempted by a caller who
/// is not the thread's owner. Each must be refused before it reaches the
/// host; `same_tenant` callers get `authorization_denied`, another tenant's
/// callers some error (the resource is not theirs to name).
async fn refused_on_someone_elses_thread(
    server: &Server,
    user: &str,
    label: &str,
    thread_id: &str,
    turn_id: &str,
    same_tenant: bool,
) {
    let check = |what: &str, error: SdkError| {
        if same_tenant {
            assert_eq!(
                wire_code(&error),
                Some(WireErrorCode::AuthorizationDenied),
                "{label} {what}: {error}"
            );
        } else {
            assert!(wire_code(&error).is_some(), "{label} {what}: {error}");
        }
    };
    let mut client = server.connect_as(user, label).await;
    check("resume", client.thread_resume(thread_id).await.unwrap_err());
    check(
        "fork",
        client.thread_fork(thread_id, None).await.unwrap_err(),
    );
    check(
        "start on the thread's agent",
        client
            .thread_start(ThreadStartOptions {
                agent_id: Some(thread_id.to_string()),
                ..ThreadStartOptions::default()
            })
            .await
            .unwrap_err(),
    );
    check("status", client.turn_status(thread_id).await.unwrap_err());
    check(
        "steer",
        client
            .turn_steer(thread_id, turn_id, "do something else")
            .await
            .unwrap_err(),
    );
    check(
        "interrupt",
        client.turn_interrupt(thread_id, turn_id).await.unwrap_err(),
    );
    check("files", client.thread_files(thread_id).await.unwrap_err());
    check(
        "file",
        client.thread_file(thread_id, "plan.md").await.unwrap_err(),
    );
    check("skills", client.thread_skills(thread_id).await.unwrap_err());
    check(
        "compact",
        client.thread_compact(thread_id, None).await.unwrap_err(),
    );
    // The agent operations reach the same conversation.
    check(
        "send_message",
        client
            .send_message(thread_id, "what did the owner say?")
            .await
            .unwrap_err(),
    );
    check(
        "receipts",
        client
            .list_receipts(thread_id, None, None, None)
            .await
            .unwrap_err(),
    );
    assert!(
        client
            .thread_list()
            .await
            .unwrap()
            .iter()
            .all(|info| info.thread_id != thread_id),
        "{label} lists the owner's thread"
    );
    // The streams: a new turn and a re-attach to the running one.
    let mut start = server
        .connect_as(user, label)
        .await
        .start_turn(thread_id, "take over", TurnOptions::headless())
        .await
        .unwrap();
    check("turn start", start.next().await.unwrap_err());
    let mut attach = server
        .connect_as(user, label)
        .await
        .attach_turn(thread_id, turn_id, None)
        .await
        .unwrap();
    check("turn attach", attach.next().await.unwrap_err());
}

#[tokio::test]
async fn every_thread_and_turn_operation_belongs_to_the_thread_owner() {
    let world = tenancy(deleting_script).await;
    let victim = world.server.workspace.join("victim.txt");
    std::fs::write(&victim, "precious").unwrap();
    let mut thread = world.owner_thread().await;
    let thread_id = thread.thread_id().to_string();
    let mut turn = thread
        .start_turn("clean up", TurnOptions::interactive())
        .await
        .unwrap();
    let turn_id = turn.turn_id().to_string();
    let mut items = Vec::new();
    let request = next_request(&mut turn, &mut items).await;

    // Another user of the tenant, a read-only credential of the tenant and
    // an administrator of another tenant: refused everything.
    for (user, label, same_tenant) in [
        (&world.colleague, "colleague", true),
        (&world.reader, "reader", true),
        (&world.outsider, "outsider", false),
    ] {
        refused_on_someone_elses_thread(
            &world.server,
            user,
            label,
            &thread_id,
            &turn_id,
            same_tenant,
        )
        .await;
    }
    assert!(victim.exists(), "no refused operation ran the call");
    assert_eq!(
        thread.refresh().await.unwrap().pending_requests,
        vec![request.clone()],
        "the turn is untouched"
    );

    // The owner reads and steers its own thread.
    let mut owner = world.server.connect_as(&world.owner, "owner").await;
    assert_eq!(
        owner
            .thread_resume(&thread_id)
            .await
            .unwrap()
            .pending_requests,
        vec![request.clone()]
    );
    assert!(owner.turn_status(&thread_id).await.unwrap().is_some());
    owner.thread_files(&thread_id).await.unwrap();
    owner
        .turn_steer(&thread_id, &turn_id, "carry on")
        .await
        .unwrap();
    assert!(owner
        .thread_list()
        .await
        .unwrap()
        .iter()
        .any(|info| info.thread_id == thread_id));
    let attached = owner_attach(&world, &thread_id, &turn_id).await;
    assert!(attached, "the owner re-attaches to its turn");

    // A tenant administrator may read, attach and interrupt it.
    let mut admin = world.server.connect_as(&world.admin, "admin").await;
    assert_eq!(
        admin
            .thread_resume(&thread_id)
            .await
            .unwrap()
            .pending_requests,
        vec![request.clone()]
    );
    assert!(admin.turn_status(&thread_id).await.unwrap().is_some());
    admin.thread_files(&thread_id).await.unwrap();
    assert!(admin
        .thread_list()
        .await
        .unwrap()
        .iter()
        .any(|info| info.thread_id == thread_id));
    let mut attach = world
        .server
        .connect_as(&world.admin, "admin-stream")
        .await
        .attach_turn(&thread_id, &turn_id, None)
        .await
        .unwrap();
    assert!(attach.next().await.unwrap().is_some());
    drop(attach);
    assert!(admin.turn_interrupt(&thread_id, &turn_id).await.unwrap());
    let (outcome, _, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Interrupted);
    assert!(victim.exists());

    // The trusted system caller reaches it too.
    let mut system = world.server.connect().await;
    assert_eq!(
        system.thread_resume(&thread_id).await.unwrap().thread_id,
        thread_id
    );

    // Forks: the owner's and the administrator's each belong to whoever
    // forked; the colleague still cannot read either.
    let owners_fork = owner.thread_fork(&thread_id, None).await.unwrap();
    let admins_fork = admin.thread_fork(&thread_id, None).await.unwrap();
    let mut colleague = world.server.connect_as(&world.colleague, "colleague").await;
    for fork in [&owners_fork, &admins_fork] {
        let error = colleague.thread_resume(&fork.thread_id).await.unwrap_err();
        assert_eq!(wire_code(&error), Some(WireErrorCode::AuthorizationDenied));
    }
    owner.thread_resume(&owners_fork.thread_id).await.unwrap();
    let error = owner
        .thread_resume(&admins_fork.thread_id)
        .await
        .unwrap_err();
    assert_eq!(wire_code(&error), Some(WireErrorCode::AuthorizationDenied));

    // The colleague's own thread is the colleague's.
    let colleague_thread = colleague
        .thread_start(ThreadStartOptions::default())
        .await
        .unwrap();
    colleague
        .thread_resume(&colleague_thread.thread_id)
        .await
        .unwrap();
    let error = owner
        .thread_resume(&colleague_thread.thread_id)
        .await
        .unwrap_err();
    assert_eq!(wire_code(&error), Some(WireErrorCode::AuthorizationDenied));
}

async fn owner_attach(world: &Tenancy, thread_id: &str, turn_id: &str) -> bool {
    let mut attach = world
        .server
        .connect_as(&world.owner, "owner-attach")
        .await
        .attach_turn(thread_id, turn_id, None)
        .await
        .unwrap();
    matches!(attach.next().await, Ok(Some(_)))
}

/// A thread started before owners were recorded has no owner: only a
/// tenant administrator and the trusted system caller may reach it.
#[tokio::test]
async fn a_thread_with_no_recorded_owner_is_for_administrators_only() {
    let world = tenancy(deleting_script).await;
    let legacy = world.agent.to_string();
    world
        .server
        .kernel
        .context_manager
        .kv_put(
            world.agent,
            harness_server::THREAD_META_KEY,
            r#"{"title":"before owners","created_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
    for (user, label) in [(&world.owner, "owner"), (&world.colleague, "colleague")] {
        let mut client = world.server.connect_as(user, label).await;
        let error = client.thread_resume(&legacy).await.unwrap_err();
        assert_eq!(
            wire_code(&error),
            Some(WireErrorCode::AuthorizationDenied),
            "{label}: {error}"
        );
        assert!(client
            .thread_list()
            .await
            .unwrap()
            .iter()
            .all(|info| info.thread_id != legacy));
    }
    let mut admin = world.server.connect_as(&world.admin, "admin").await;
    assert_eq!(
        admin.thread_resume(&legacy).await.unwrap().title,
        "before owners"
    );
    let mut system = world.server.connect().await;
    system.thread_resume(&legacy).await.unwrap();

    // An unreadable record is unowned too, never "no thread".
    world
        .server
        .kernel
        .context_manager
        .kv_put(world.agent, harness_server::THREAD_META_KEY, "not json")
        .unwrap();
    let mut colleague = world.server.connect_as(&world.colleague, "colleague").await;
    let error = colleague
        .send_message(&legacy, "anything")
        .await
        .unwrap_err();
    assert_eq!(wire_code(&error), Some(WireErrorCode::AuthorizationDenied));
}

#[tokio::test]
async fn a_dry_run_turn_judges_changes_without_making_them() {
    let server = Server::new(writing_script).await;
    let note = server.workspace.join("notes.txt");
    let mut thread = server.thread().await;

    // One call, judged: nothing runs, nothing is counted.
    let verdict = thread
        .dry_run_tool("delete_file", json!({"path": "notes.txt"}))
        .await
        .unwrap();
    assert_eq!(verdict["would"]["verdict"], "needs_approval", "{verdict}");
    assert_eq!(verdict["would"]["policy"], "user", "{verdict}");
    assert_eq!(verdict["read_only"], false);
    let verdict = thread
        .dry_run_tool("read_file", json!({"path": "notes.txt"}))
        .await
        .unwrap();
    assert_eq!(verdict["read_only"], true, "{verdict}");

    let turn = thread
        .start_turn("write the note", TurnOptions::headless().with_dry_run(true))
        .await
        .unwrap();
    let (outcome, items, _) = drive(&mut thread, turn, |_| None).await;
    assert_eq!(outcome.stop_reason, StopReason::Completed);
    assert!(!note.exists(), "a dry-run turn wrote a file");
    let previews = completed(&items);
    assert_eq!(previews.len(), 1, "{items:?}");
    assert!(previews[0].3.contains("dry_run"), "{previews:?}");
    assert!(thread.checkpoints().await.unwrap().is_empty());

    // The next turn is not a dry run.
    assert_eq!(
        write_the_note(&mut thread, TurnOptions::headless())
            .await
            .stop_reason,
        StopReason::Completed
    );
    assert!(note.exists());

    // An orchestrated turn already waits for approval; dry run is refused.
    let error = thread
        .start_turn(
            "write the note",
            TurnOptions::headless()
                .with_mode(TurnMode::Orchestrate)
                .with_dry_run(true),
        )
        .await
        .unwrap()
        .next()
        .await
        .unwrap_err();
    assert_eq!(
        wire_code(&error),
        Some(WireErrorCode::InvalidArgument),
        "{error}"
    );
}

#[tokio::test]
async fn skills_are_listed_and_switched_by_who_may_switch_them() {
    let world = tenancy(writing_script).await;
    let tenant = world
        .server
        .kernel
        .context_manager
        .agent_tenant(world.agent)
        .unwrap()
        .unwrap();
    let store =
        kernel::skills::SkillStore::from_store(Arc::clone(&world.server.kernel.context_manager));
    let bundle = kernel::skills::SkillBundle::from_parts(
        "---\nname: release-notes\ndescription: Draft release notes.\n---\n\nWrite NOTES.md.\n",
        None,
        Vec::new(),
    )
    .unwrap();
    store
        .install_unsigned(
            &tenant,
            "admin",
            &bundle,
            kernel::skills::SkillScope::Global,
        )
        .unwrap();
    store
        .propose(
            world.agent,
            "tidy-imports",
            "Sort imports.",
            "Sort the imports.",
        )
        .unwrap();
    let mut thread = world.owner_thread().await;
    let thread_id = thread.thread_id().to_string();

    let skills = thread.skills().await.unwrap();
    let names: Vec<(&str, bool, bool)> = skills
        .iter()
        .map(|skill| (skill.name.as_str(), skill.enabled, skill.visible))
        .collect();
    assert_eq!(
        names,
        vec![
            ("release-notes", true, true),
            ("tidy-imports", false, false)
        ],
        "{skills:?}"
    );

    // The owner may enable the skill its own agent proposed, but not switch
    // off one every agent of the tenant shares.
    let enabled = thread
        .set_skill_enabled("tidy-imports", None, true)
        .await
        .unwrap();
    assert!(enabled.enabled && enabled.visible, "{enabled:?}");
    let error = thread
        .set_skill_enabled("release-notes", None, false)
        .await
        .unwrap_err();
    assert_eq!(wire_code(&error), Some(WireErrorCode::AuthorizationDenied));
    // Another user of the tenant may do neither, nor list them.
    let mut colleague = world.server.connect_as(&world.colleague, "colleague").await;
    for result in [
        colleague
            .thread_skill_set_enabled(&thread_id, "tidy-imports", None, false)
            .await
            .map(|_| ()),
        colleague.thread_skills(&thread_id).await.map(|_| ()),
    ] {
        assert_eq!(
            wire_code(&result.unwrap_err()),
            Some(WireErrorCode::AuthorizationDenied)
        );
    }
    let mut outsider = world.server.connect_as(&world.outsider, "outsider").await;
    assert!(outsider.thread_skills(&thread_id).await.is_err());
    // A tenant administrator may.
    let mut admin = world.server.connect_as(&world.admin, "admin").await;
    let disabled = admin
        .thread_skill_set_enabled(&thread_id, "release-notes", Some("global".into()), false)
        .await
        .unwrap();
    assert!(!disabled.enabled && !disabled.visible);
    assert!(!store
        .visible_to_agent(world.agent)
        .unwrap()
        .iter()
        .any(|record| record.name == "release-notes"));
}
