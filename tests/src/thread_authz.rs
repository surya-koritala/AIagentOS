//! Thread ownership over the wire.
//!
//! Inside a tenant, a thread belongs to the user who started it. The kernel's
//! wire refuses every operation on an existing thread or turn (and every
//! agent operation on a thread's agent) before it reaches the conversation
//! host unless the caller is the thread's owner, an administrator of its
//! tenant, or the trusted system caller. These tests drive a real
//! `SyscallServer` with a stub host that only records what reached it, so a
//! refusal is proved to happen in the kernel, for every surface at once.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use kernel::auth::Role;
use kernel::conversation::{
    ConversationCaller, ConversationError, ConversationHost, ConversationRequest,
    ConversationResponse, StopReason, ThreadInfo, ThreadOwnership, TurnFrame, TurnItem, TurnOpen,
    TurnOwner, TurnUsage,
};
use kernel::syscall_server::{Syscall, SyscallServer};
use kernel::{AgentConfig, AgentId, AgentKernelImpl, Priority};
use starlings_sdk::{KernelClient, SdkError, TurnOptions, WireErrorCode};

/// A conversation host that serves anything and counts what reached it.
#[derive(Default)]
struct StubHost {
    owners: Mutex<HashMap<AgentId, ThreadOwnership>>,
    reached: AtomicUsize,
}

impl StubHost {
    fn reached(&self) -> usize {
        self.reached.load(Ordering::SeqCst)
    }
}

fn info(agent: AgentId) -> ThreadInfo {
    ThreadInfo {
        thread_id: agent.to_string(),
        agent_id: agent.to_string(),
        title: "thread".into(),
        created_at: "2026-12-01T00:00:00Z".into(),
        forked_from: None,
        agent_state: "Ready".into(),
        turn: None,
        pending_requests: Vec::new(),
    }
}

#[async_trait]
impl ConversationHost for StubHost {
    async fn request(
        &self,
        _caller: &ConversationCaller,
        request: ConversationRequest,
    ) -> Result<ConversationResponse, ConversationError> {
        self.reached.fetch_add(1, Ordering::SeqCst);
        Ok(match request {
            // Every thread the host knows, of every tenant: the wire must
            // filter the list down to what the caller may read.
            ConversationRequest::ThreadList => ConversationResponse::Threads(
                self.owners
                    .lock()
                    .unwrap()
                    .keys()
                    .copied()
                    .map(info)
                    .collect(),
            ),
            _ => ConversationResponse::Accepted { accepted: true },
        })
    }

    async fn open_turn(
        &self,
        _caller: &ConversationCaller,
        _open: TurnOpen,
    ) -> Result<tokio::sync::mpsc::Receiver<TurnFrame>, ConversationError> {
        self.reached.fetch_add(1, Ordering::SeqCst);
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        sender
            .send(TurnFrame {
                sequence: 0,
                item: TurnItem::TurnCompleted {
                    stop_reason: StopReason::Completed,
                    content: String::new(),
                    usage: TurnUsage::default(),
                    receipt_id: None,
                },
            })
            .await
            .unwrap();
        Ok(receiver)
    }

    fn thread_owner(&self, agent: AgentId) -> Result<ThreadOwnership, ConversationError> {
        Ok(self
            .owners
            .lock()
            .unwrap()
            .get(&agent)
            .cloned()
            .unwrap_or(ThreadOwnership::NoThread))
    }
}

struct World {
    kernel: Arc<AgentKernelImpl>,
    host: Arc<StubHost>,
    address: String,
    tenant: String,
    owner: String,
    colleague: String,
    reader: String,
    admin: String,
    outsider: String,
}

fn agent_config(name: &str) -> AgentConfig {
    AgentConfig {
        name: name.to_string(),
        task: "thread ownership".to_string(),
        llm_provider: "stub".to_string(),
        permission_profile: "standard".to_string(),
        priority: Priority::new(3).unwrap(),
        sandbox_config: None,
    }
}

impl World {
    async fn new() -> Self {
        let kernel = Arc::new(AgentKernelImpl::new().unwrap());
        let host = Arc::new(StubHost::default());
        assert!(kernel.set_conversation_host(Arc::clone(&host) as Arc<dyn ConversationHost>));
        let tenant = kernel.create_tenant("acme").await.unwrap();
        let other = kernel.create_tenant("globex").await.unwrap();
        let mut users = Vec::new();
        for (tenant, name, role) in [
            (&tenant, "owner", Role::User),
            (&tenant, "colleague", Role::User),
            (&tenant, "reader", Role::ReadOnly),
            (&tenant, "admin", Role::Admin),
            (&other, "outsider", Role::Admin),
        ] {
            users.push(
                kernel
                    .register_user(tenant, name, &format!("{name}@example.test"), role)
                    .await
                    .unwrap(),
            );
        }
        let server = SyscallServer::bind(Arc::clone(&kernel), "127.0.0.1:0")
            .await
            .unwrap();
        let address = server.local_addr().unwrap().to_string();
        tokio::spawn(server.serve());
        let [owner, colleague, reader, admin, outsider] = <[String; 5]>::try_from(users).unwrap();
        Self {
            kernel,
            host,
            address,
            tenant,
            owner,
            colleague,
            reader,
            admin,
            outsider,
        }
    }

    /// A tenant agent whose thread has `ownership`.
    async fn thread(&self, ownership: ThreadOwnership) -> AgentId {
        let agent = self
            .kernel
            .create_agent_for_tenant(&self.tenant, agent_config("thread"))
            .await
            .unwrap()
            .id;
        self.host.owners.lock().unwrap().insert(agent, ownership);
        agent
    }

    fn user_owner(&self, user: &str) -> ThreadOwnership {
        ThreadOwnership::Owned(TurnOwner::User {
            tenant_id: self.tenant.clone(),
            user_id: user.to_string(),
        })
    }

    /// A connection: `None` is the trusted system caller.
    async fn connect(&self, user: Option<&str>) -> KernelClient {
        let mut client = KernelClient::connect(&self.address).await.unwrap();
        if let Some(user) = user {
            let key = self
                .kernel
                .issue_api_key(user, "thread-authz")
                .await
                .unwrap();
            client.authenticate(key).await.unwrap();
        }
        client
    }
}

/// Every non-streaming operation that reaches an existing thread, and one
/// agent operation on the thread's agent.
fn thread_calls(thread: &str) -> Vec<(&'static str, Syscall)> {
    let id = || thread.to_string();
    vec![
        (
            "thread_start on the thread's agent",
            Syscall::ThreadStart {
                agent_id: Some(id()),
                title: None,
                provider: None,
                profile: None,
            },
        ),
        ("thread_resume", Syscall::ThreadResume { thread_id: id() }),
        (
            "thread_fork",
            Syscall::ThreadFork {
                thread_id: id(),
                title: None,
            },
        ),
        (
            "thread_compact",
            Syscall::ThreadCompact {
                thread_id: id(),
                focus: None,
            },
        ),
        (
            "turn_steer",
            Syscall::TurnSteer {
                thread_id: id(),
                turn_id: "t".into(),
                text: "x".into(),
            },
        ),
        (
            "turn_interrupt",
            Syscall::TurnInterrupt {
                thread_id: id(),
                turn_id: "t".into(),
            },
        ),
        ("turn_status", Syscall::TurnStatus { thread_id: id() }),
        (
            "thread_files_list",
            Syscall::ThreadFilesList { thread_id: id() },
        ),
        (
            "thread_files_read",
            Syscall::ThreadFilesRead {
                thread_id: id(),
                name: "plan.md".into(),
            },
        ),
        (
            "thread_checkpoints_list",
            Syscall::ThreadCheckpointsList { thread_id: id() },
        ),
        (
            "thread_rewind",
            Syscall::ThreadRewind {
                thread_id: id(),
                to: None,
                scope: Default::default(),
                force: false,
                preview: false,
            },
        ),
        (
            "thread_rewind preview",
            Syscall::ThreadRewind {
                thread_id: id(),
                to: None,
                scope: Default::default(),
                force: false,
                preview: true,
            },
        ),
        (
            "thread_undo",
            Syscall::ThreadUndo {
                thread_id: id(),
                force: false,
                preview: false,
            },
        ),
        (
            "thread_dry_run_tool",
            Syscall::ThreadDryRunTool {
                thread_id: id(),
                tool: "read_file".into(),
                arguments: serde_json::json!({"path": "a"}),
            },
        ),
        (
            "thread_skills_list",
            Syscall::ThreadSkillsList { thread_id: id() },
        ),
        (
            "thread_skills_set",
            Syscall::ThreadSkillSet {
                thread_id: id(),
                name: "s".into(),
                scope: None,
                enabled: false,
            },
        ),
    ]
}

fn code(error: &SdkError) -> Option<WireErrorCode> {
    match error {
        SdkError::Wire { code, .. } => Some(*code),
        _ => None,
    }
}

/// Whether `user` may run every thread operation on `thread`. Asserts that
/// the answer is the same for every operation, that a refusal never reaches
/// the host, and that an allowed call does.
async fn may_operate(world: &World, user: Option<&str>, thread: AgentId) -> bool {
    let thread_id = thread.to_string();
    let mut client = world.connect(user).await;
    let mut verdicts = Vec::new();
    for (name, call) in thread_calls(&thread_id) {
        let before = world.host.reached();
        let result = client.call(call).await;
        let reached = world.host.reached() > before;
        match result {
            Ok(_) => assert!(reached, "{user:?} {name}: allowed without the host"),
            Err(error) => {
                assert!(!reached, "{user:?} {name}: refused after reaching the host");
                assert!(code(&error).is_some(), "{user:?} {name}: {error}");
            }
        }
        verdicts.push((name, reached));
    }
    // The streams: a new turn and a re-attach.
    for attach in [false, true] {
        let before = world.host.reached();
        let stream = world.connect(user).await;
        let mut turn = if attach {
            stream.attach_turn(&thread_id, "t", None).await.unwrap()
        } else {
            stream
                .start_turn(&thread_id, "go", TurnOptions::headless())
                .await
                .unwrap()
        };
        let first = turn.next().await;
        let reached = world.host.reached() > before;
        assert_eq!(
            first.is_ok(),
            reached,
            "{user:?} attach={attach}: {first:?}"
        );
        verdicts.push((if attach { "turn_attach" } else { "turn_start" }, reached));
    }
    let allowed = verdicts[0].1;
    assert!(
        verdicts.iter().all(|(_, reached)| *reached == allowed),
        "{user:?}: operations disagree: {verdicts:?}"
    );
    allowed
}

#[tokio::test]
async fn only_the_owner_a_tenant_admin_or_the_system_reach_a_users_thread() {
    let world = World::new().await;
    let thread = world.thread(world.user_owner(&world.owner)).await;
    assert!(may_operate(&world, Some(&world.owner), thread).await);
    assert!(!may_operate(&world, Some(&world.colleague), thread).await);
    assert!(!may_operate(&world, Some(&world.reader), thread).await);
    assert!(!may_operate(&world, Some(&world.outsider), thread).await);
    assert!(may_operate(&world, Some(&world.admin), thread).await);
    assert!(may_operate(&world, None, thread).await);
}

#[tokio::test]
async fn a_thread_without_a_recorded_owner_is_for_administrators_and_the_system() {
    let world = World::new().await;
    let legacy = world.thread(ThreadOwnership::Unrecorded).await;
    assert!(!may_operate(&world, Some(&world.owner), legacy).await);
    assert!(!may_operate(&world, Some(&world.colleague), legacy).await);
    assert!(!may_operate(&world, Some(&world.reader), legacy).await);
    assert!(may_operate(&world, Some(&world.admin), legacy).await);
    assert!(may_operate(&world, None, legacy).await);
}

#[tokio::test]
async fn a_thread_the_system_started_is_the_systems() {
    let world = World::new().await;
    let thread = world
        .thread(ThreadOwnership::Owned(TurnOwner::System))
        .await;
    assert!(!may_operate(&world, Some(&world.owner), thread).await);
    assert!(!may_operate(&world, Some(&world.admin), thread).await);
    assert!(may_operate(&world, None, thread).await);
}

#[tokio::test]
async fn agent_operations_on_a_threads_agent_follow_the_thread_owner() {
    let world = World::new().await;
    let thread = world.thread(world.user_owner(&world.owner)).await;
    let plain = world
        .kernel
        .create_agent_for_tenant(&world.tenant, agent_config("plain"))
        .await
        .unwrap()
        .id;
    let receipts = |agent: AgentId| Syscall::ListReceipts {
        agent_id: agent.to_string(),
        since: None,
        until: None,
        limit: None,
    };
    for (user, allowed) in [
        (&world.owner, true),
        (&world.admin, true),
        (&world.colleague, false),
        (&world.reader, false),
    ] {
        let mut client = world.connect(Some(user)).await;
        let result = client.call(receipts(thread)).await;
        assert_eq!(result.is_ok(), allowed, "{user}: {result:?}");
        if let Err(error) = result {
            assert_eq!(code(&error), Some(WireErrorCode::AuthorizationDenied));
        }
        // An agent with no thread is fenced by its tenant only, as before.
        client.call(receipts(plain)).await.unwrap();
    }
}

/// Session approval rules are served by the kernel, not the host, but they
/// are policy over a thread's tool calls: listing and revoking them follows
/// the thread owner (with change access) like every other thread operation.
#[tokio::test]
async fn approval_rule_operations_follow_the_thread_owner() {
    let world = World::new().await;
    let thread = world.thread(world.user_owner(&world.owner)).await;
    let calls = || {
        [
            Syscall::ApprovalRulesList {
                thread_id: thread.to_string(),
            },
            Syscall::ApprovalRuleRevoke {
                thread_id: thread.to_string(),
                rule_id: "no-such-rule".into(),
            },
        ]
    };
    for (user, allowed) in [
        (Some(&world.owner), true),
        (Some(&world.admin), true),
        (None, true),
        (Some(&world.colleague), false),
        (Some(&world.reader), false),
        (Some(&world.outsider), false),
    ] {
        let mut client = world.connect(user.map(String::as_str)).await;
        for call in calls() {
            let result = client.call(call).await;
            assert_eq!(result.is_ok(), allowed, "{user:?}: {result:?}");
            if let Err(error) = result {
                assert_eq!(code(&error), Some(WireErrorCode::AuthorizationDenied));
            }
        }
    }
}

#[tokio::test]
async fn starting_a_thread_on_an_agent_with_none_is_open_to_the_tenant() {
    let world = World::new().await;
    let plain = world
        .kernel
        .create_agent_for_tenant(&world.tenant, agent_config("plain"))
        .await
        .unwrap()
        .id;
    let before = world.host.reached();
    world
        .connect(Some(&world.colleague))
        .await
        .call(Syscall::ThreadStart {
            agent_id: Some(plain.to_string()),
            title: None,
            provider: None,
            profile: None,
        })
        .await
        .unwrap();
    assert_eq!(world.host.reached(), before + 1);
}

#[tokio::test]
async fn a_thread_list_shows_only_the_threads_the_caller_may_read() {
    let world = World::new().await;
    let owners = world.thread(world.user_owner(&world.owner)).await;
    let colleagues = world.thread(world.user_owner(&world.colleague)).await;
    let legacy = world.thread(ThreadOwnership::Unrecorded).await;
    let list = |user: Option<&str>| {
        let world = &world;
        let user = user.map(str::to_string);
        async move {
            let mut client = world.connect(user.as_deref()).await;
            let mut ids: Vec<String> = match client.call(Syscall::ThreadList).await.unwrap() {
                kernel::syscall_server::SyscallReply::Threads { threads } => {
                    threads.into_iter().map(|thread| thread.thread_id).collect()
                }
                other => panic!("unexpected reply {other:?}"),
            };
            ids.sort();
            ids
        }
    };
    let sorted = |mut ids: Vec<AgentId>| {
        ids.sort_by_key(|id| id.to_string());
        ids.into_iter().map(|id| id.to_string()).collect::<Vec<_>>()
    };
    assert_eq!(list(Some(&world.owner)).await, sorted(vec![owners]));
    assert_eq!(list(Some(&world.colleague)).await, sorted(vec![colleagues]));
    assert!(list(Some(&world.reader)).await.is_empty());
    assert!(list(Some(&world.outsider)).await.is_empty());
    assert_eq!(
        list(Some(&world.admin)).await,
        sorted(vec![owners, colleagues, legacy])
    );
    assert_eq!(list(None).await, sorted(vec![owners, colleagues, legacy]));
}

#[tokio::test]
async fn answering_a_server_request_is_left_to_the_answer_rule() {
    // The kernel does not pre-empt `conversation::authorize_answer`, which
    // decides answers in the host against the turn's owner.
    let world = World::new().await;
    let thread = world.thread(world.user_owner(&world.owner)).await;
    let before = world.host.reached();
    world
        .connect(Some(&world.colleague))
        .await
        .call(Syscall::ServerRequestAnswer {
            thread_id: thread.to_string(),
            request_id: "r".into(),
            answer: kernel::conversation::ServerRequestAnswer::Approve,
        })
        .await
        .unwrap();
    assert_eq!(world.host.reached(), before + 1);
}
