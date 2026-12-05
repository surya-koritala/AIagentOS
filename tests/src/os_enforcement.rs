//! OS-ness end-to-end enforcement tests.
//!
//! These tests are the proof that the Linux-mapped subsystems are load-bearing
//! on the runtime path: registering an agent with the kernel and exercising
//! the syscall gate must produce the right denials for capability, MAC, and
//! cgroup violations. If any of these flake, the "Starlings" framing is
//! broken — these are the contract.

use std::sync::Arc;

use kernel::agent_struct::CapabilitySet;
use kernel::cgroups::{CgroupLimits, CgroupManager};
use kernel::mac::PolicyRule;
use kernel::syscall_gate::{GateDenial, SyscallGate};

fn fresh_gate() -> (Arc<SyscallGate>, Arc<CgroupManager>) {
    let cgroups = Arc::new(CgroupManager::new());
    let gate = Arc::new(SyscallGate::with_mac(cgroups.clone(), false, Vec::new()));
    (gate, cgroups)
}

async fn execute_kernel_tool(
    kernel: &kernel::AgentKernelImpl,
    agent: uuid::Uuid,
    name: &str,
    arguments: serde_json::Value,
) -> Result<kernel::resources::ResourceResponse, kernel::ResourceError> {
    use kernel::resources::ResourceBroker;

    let (prepared, _guard) = kernel
        .tool_registry
        .authorize_and_acquire_call(&kernel.syscall_gate, agent, name, &arguments)
        .await
        .map_err(|error| kernel::ResourceError::OperationFailed(error.to_string()))?;
    kernel.resource_broker.execute(prepared.request).await
}

/// Capability layer: an agent with no CAP_NET_ACCESS is denied a network tool.
#[tokio::test]
async fn capability_denies_network_tool_without_cap_net() {
    let (gate, _cg) = fresh_gate();
    let kid = uuid::Uuid::new_v4();
    // Read-only-ish caps: no CAP_NET_ACCESS.
    gate.register_agent(kid, CapabilitySet::none(), None);

    let result = gate
        .check_tool_call(kid, "http_get", "https://example.com", 5)
        .await;
    match result {
        Err(GateDenial::MissingCapability(cap)) => assert_eq!(cap, CapabilitySet::CAP_NET_ACCESS),
        other => panic!(
            "expected MissingCapability(CAP_NET_ACCESS), got {:?}",
            other
        ),
    }

    // Reads should still pass — no capability required.
    let result = gate
        .check_tool_call(kid, "read_file", "/etc/hosts", 5)
        .await;
    assert!(
        result.is_ok(),
        "read_file should pass without capability requirements"
    );

    // Granting CAP_NET_ACCESS unblocks the network tool.
    let mut caps = CapabilitySet::none();
    caps.grant(CapabilitySet::CAP_NET_ACCESS);
    gate.set_capabilities(kid, caps);
    let result = gate
        .check_tool_call(kid, "http_get", "https://example.com", 5)
        .await;
    assert!(result.is_ok(), "http_get should pass with CAP_NET_ACCESS");
}

/// Tool payload sizes are not provider usage and therefore never mutate or
/// exhaust durable cgroup token quota.
#[tokio::test]
async fn tool_payload_size_does_not_consume_cgroup_token_quota() {
    let (gate, cgroups) = fresh_gate();
    let cg = cgroups.create(
        "tight".into(),
        cgroups.root(),
        CgroupLimits {
            tokens_per_min: 100,
            ..Default::default()
        },
    );

    let kid = uuid::Uuid::new_v4();
    gate.register_agent(kid, CapabilitySet::all(), Some(cg));

    // Compatibility accounting is deliberately a no-op. Only actual LLM
    // provider usage is reserved and reconciled by the durable rate limiter.
    gate.record_tool_usage(kid, 90);
    let result = gate
        .check_tool_call(kid, "read_file", "/etc/hosts", u64::MAX)
        .await;
    assert!(result.is_ok(), "tool payload size must not burn LLM quota");
    assert_eq!(cgroups.get(cg).unwrap().usage.tokens_this_min, 0);
}

/// MAC layer: an enforcing MAC policy denies a labelled agent's tool action.
#[tokio::test]
async fn mac_policy_denies_labelled_agent() {
    let (gate, _cg) = fresh_gate();
    let kid = uuid::Uuid::new_v4();
    let pid = gate.register_agent(kid, CapabilitySet::all(), None);

    gate.set_mac_enforcing(true).await;
    gate.label_mac_agent(pid, "untrusted".into()).await;
    // Deny writes; allow everything else.
    gate.load_mac_policy(vec![
        PolicyRule {
            subject: "untrusted".into(),
            action: "write".into(),
            object: "*".into(),
            decision: "deny".into(),
        },
        PolicyRule {
            subject: "untrusted".into(),
            action: "*".into(),
            object: "*".into(),
            decision: "allow".into(),
        },
    ])
    .await;

    let result = gate
        .check_tool_call(kid, "write_file", "/tmp/secret", 5)
        .await;
    assert!(matches!(result, Err(GateDenial::MacDeny { .. })));

    // Reads must still pass under the same policy.
    let result = gate
        .check_tool_call(kid, "read_file", "/tmp/secret", 5)
        .await;
    assert!(
        result.is_ok(),
        "read should be allowed by the * → allow rule"
    );
}

/// Three layers stack: the gate hits whichever fires first, but counters
/// reflect the actual layer denied.
#[tokio::test]
async fn enforcement_stacks_capability_mac_and_cgroup_concurrency() {
    let (gate, cgroups) = fresh_gate();
    let cg = cgroups.create(
        "stacked".into(),
        cgroups.root(),
        CgroupLimits {
            max_concurrent_tool_calls: 1,
            ..Default::default()
        },
    );

    // Agent A: no CAP_FILE_WRITE. Capability layer should fire first.
    let a = uuid::Uuid::new_v4();
    gate.register_agent(a, CapabilitySet::none(), Some(cg));
    let r = gate.check_tool_call(a, "write_file", "/tmp/x", 5).await;
    assert!(matches!(r, Err(GateDenial::MissingCapability(_))));

    // Agent B: has all caps but MAC denies writes.
    let b = uuid::Uuid::new_v4();
    let pid_b = gate.register_agent(b, CapabilitySet::all(), Some(cg));
    gate.set_mac_enforcing(true).await;
    gate.label_mac_agent(pid_b, "ro".into()).await;
    gate.load_mac_policy(vec![
        PolicyRule {
            subject: "ro".into(),
            action: "write".into(),
            object: "*".into(),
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
    let r = gate.check_tool_call(b, "write_file", "/tmp/y", 5).await;
    assert!(matches!(r, Err(GateDenial::MacDeny { .. })));

    // Agent C: has caps and MAC allows, but its one structural tool slot is
    // already held.
    let c = uuid::Uuid::new_v4();
    let pid_c = gate.register_agent(c, CapabilitySet::all(), Some(cg));
    gate.label_mac_agent(pid_c, "ok".into()).await;
    // Existing rules already include subject "*" allow which matches "ok".
    let first_slot = gate.acquire_tool_call(c).unwrap();
    let r = gate.acquire_tool_call(c);
    assert!(matches!(r, Err(GateDenial::CgroupToolLimit)));
    drop(first_slot);

    let stats = gate.stats();
    assert_eq!(stats.denied_capability, 1);
    assert_eq!(stats.denied_mac, 1);
    assert_eq!(stats.denied_cgroup, 1);
}

/// Phase 2: creating an agent through the unified kernel really places it in
/// CFS, the default namespaces, and procfs — the OS-style subsystems are no
/// longer just decorative on a separate `OsKernel`.
#[tokio::test]
async fn unified_kernel_places_agent_in_os_subsystems() {
    use kernel::namespaces::NamespaceType;
    use kernel::{AgentConfig, AgentKernelImpl};

    let kernel = AgentKernelImpl::new().expect("kernel new");

    let config = AgentConfig {
        name: "phase-2-agent".into(),
        task: "test".into(),
        llm_provider: "stub".into(),
        permission_profile: "standard".into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: None,
    };
    let handle = kernel.create_agent_full(config).await.expect("create");
    let pid = kernel
        .syscall_gate
        .pid_of(handle.id)
        .expect("pid registered with gate");

    // 1. CFS scheduler holds the agent.
    {
        let sched = kernel.os.cfs.lock().await;
        assert!(
            sched.runnable_count() >= 1,
            "CFS should have the new agent enqueued"
        );
    }

    // 2. Default Agent namespace contains the PID.
    let agent_ns = kernel
        .os
        .namespaces
        .default_ns(NamespaceType::Agent)
        .expect("default agent ns");
    assert!(
        kernel.os.namespaces.members(agent_ns).contains(&pid),
        "agent should be a member of the default Agent namespace"
    );

    // 3. ProcFs has agent metadata.
    {
        let procfs = kernel.os.procfs.lock().await;
        let entry = procfs.read(&format!("/agents/{}/state", pid));
        assert!(
            entry.is_some(),
            "procfs should expose state for the new agent"
        );
    }

    // 4. After shutdown, the gate has unregistered the agent.
    kernel.shutdown().await.expect("shutdown");
    assert!(
        kernel.syscall_gate.pid_of(handle.id).is_none(),
        "syscall gate should drop the agent on shutdown"
    );
}

/// Phase 3: a tool registered in namespace X is invisible to an agent in
/// namespace Y. The gate denies with `NotInNamespace` (≈ ENOENT) — the LLM
/// learns nothing about a tool it cannot see.
#[tokio::test]
async fn namespace_isolation_denies_foreign_tool() {
    use kernel::tools::{SecurityAction, ToolSecurity};

    let (gate, _cg) = fresh_gate();

    // Two namespaces: "team-a" (id 100) and "team-b" (id 200). The actual ids
    // are arbitrary u64s — in production they come from `NamespaceRegistry`.
    let ns_a: u64 = 100;
    let ns_b: u64 = 200;

    // Tool `db_admin` is exclusive to team-a's namespace.
    gate.register_tool_namespace("db_admin", ns_a);
    let security = ToolSecurity::constant(SecurityAction::Read, "database:users");

    // Agent in team-a can call it.
    let alice = uuid::Uuid::new_v4();
    gate.register_agent(alice, CapabilitySet::all(), None);
    gate.set_agent_namespaces(alice, vec![ns_a]);
    let r = gate
        .check_tool_call_declared(alice, "db_admin", "/db/users", 5, &security)
        .await;
    assert!(
        r.is_ok(),
        "agent in tool's namespace should resolve the tool"
    );

    // Agent in team-b is denied with NotInNamespace.
    let bob = uuid::Uuid::new_v4();
    gate.register_agent(bob, CapabilitySet::all(), None);
    gate.set_agent_namespaces(bob, vec![ns_b]);
    let r = gate
        .check_tool_call_declared(bob, "db_admin", "/db/users", 5, &security)
        .await;
    match r {
        Err(GateDenial::NotInNamespace { tool, namespace }) => {
            assert_eq!(tool, "db_admin");
            assert_eq!(namespace, ns_a);
        }
        other => panic!("expected NotInNamespace denial, got {:?}", other),
    }

    // Untagged tools remain global — bob can still call read_file.
    let r = gate
        .check_tool_call(bob, "read_file", "/etc/hosts", 5)
        .await;
    assert!(r.is_ok(), "global (untagged) tools must remain visible");

    // Adding bob to team-a unblocks db_admin for him without restarting.
    gate.add_agent_namespace(bob, ns_a);
    let r = gate
        .check_tool_call_declared(bob, "db_admin", "/db/users", 5, &security)
        .await;
    assert!(
        r.is_ok(),
        "after joining the namespace bob can resolve the tool"
    );

    // Counter increment is observable.
    let stats = gate.stats();
    assert_eq!(
        stats.denied_namespace, 1,
        "one namespace denial recorded across the run"
    );
}

/// Phase 3: namespace check runs *before* MAC and capability so the agent
/// receives a uniform "doesn't exist" denial and cannot probe foreign tools
/// to discover whether they would be MAC-allowed.
#[tokio::test]
async fn namespace_denial_precedes_capability_and_mac() {
    let (gate, _cg) = fresh_gate();
    let ns_secure: u64 = 42;
    gate.register_tool_namespace("write_file", ns_secure);

    // Agent has CAP_FILE_WRITE *and* MAC would allow, but it's not in the
    // namespace — namespace must fire first.
    let kid = uuid::Uuid::new_v4();
    let pid = gate.register_agent(kid, CapabilitySet::all(), None);
    gate.set_mac_enforcing(true).await;
    gate.label_mac_agent(pid, "trusted".into()).await;
    gate.load_mac_policy(vec![PolicyRule {
        subject: "*".into(),
        action: "*".into(),
        object: "*".into(),
        decision: "allow".into(),
    }])
    .await;
    // Note: agent intentionally has no namespaces.
    let r = gate.check_tool_call(kid, "write_file", "/tmp/x", 5).await;
    match r {
        Err(GateDenial::NotInNamespace { .. }) => {}
        other => panic!(
            "namespace must take precedence over capability/MAC, got {:?}",
            other
        ),
    }

    let stats = gate.stats();
    assert_eq!(stats.denied_namespace, 1);
    assert_eq!(stats.denied_capability, 0);
    assert_eq!(stats.denied_mac, 0);
}

/// Phase 3: nice values change observable scheduler ordering. After both
/// agents accumulate equal "token spend", the lower-nice agent (higher
/// priority, larger weight) has lower vruntime and is the one CFS picks next.
#[tokio::test]
async fn nice_values_change_scheduler_pick_next() {
    use kernel::{AgentConfig, AgentKernelImpl};

    let kernel = AgentKernelImpl::new().expect("kernel new");

    let config_for = |name: &str| AgentConfig {
        name: name.to_string(),
        task: "test".into(),
        llm_provider: "stub".into(),
        permission_profile: "standard".into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: None,
    };

    let high_pri = kernel
        .create_agent_full(config_for("high-priority"))
        .await
        .expect("create high");
    let low_pri = kernel
        .create_agent_full(config_for("low-priority"))
        .await
        .expect("create low");

    kernel
        .set_nice(high_pri.id, -10)
        .await
        .expect("set nice high");
    kernel.set_nice(low_pri.id, 10).await.expect("set nice low");

    let high_pid = kernel.syscall_gate.pid_of(high_pri.id).unwrap();
    let low_pid = kernel.syscall_gate.pid_of(low_pri.id).unwrap();

    {
        let mut sched = kernel.os.cfs.lock().await;
        sched.account_tokens(high_pid, 1000);
        sched.account_tokens(low_pid, 1000);
    }

    let next = kernel.next_runnable_agent().await;
    assert_eq!(
        next,
        Some(high_pri.id),
        "after equal token spend, CFS must pick the lower-nice agent first"
    );

    let (high_share, low_share) = {
        let sched = kernel.os.cfs.lock().await;
        (sched.fair_share(high_pid), sched.fair_share(low_pid))
    };
    assert!(
        high_share > low_share,
        "fair_share for nice=-10 ({}) must exceed nice=+10 ({})",
        high_share,
        low_share
    );
}

/// Phase 3: IPC respects namespace isolation. An agent in namespace X cannot
/// send a message to an agent in namespace Y. The error is `AgentNotFound` —
/// the same response as a non-existent agent — so a sender cannot probe for
/// the existence of foreign mailboxes.
#[tokio::test]
async fn namespace_isolation_blocks_cross_namespace_ipc() {
    use kernel::ipc::AgentIpc;
    use kernel::IpcError;

    let (gate, _cg) = fresh_gate();
    let alice = uuid::Uuid::new_v4();
    let bob = uuid::Uuid::new_v4();
    let carol = uuid::Uuid::new_v4();

    gate.register_agent(alice, CapabilitySet::all(), None);
    gate.register_agent(bob, CapabilitySet::all(), None);
    gate.register_agent(carol, CapabilitySet::all(), None);

    gate.set_agent_namespaces(alice, vec![100]);
    gate.set_agent_namespaces(bob, vec![100]);
    gate.set_agent_namespaces(carol, vec![200]);

    let ipc = std::sync::Arc::new(kernel::ipc::IpcManager::new());
    ipc.set_namespace_visibility(gate.clone());
    ipc.register_agent(alice);
    ipc.register_agent(bob);
    ipc.register_agent(carol);

    ipc.send(alice, bob, serde_json::json!({"hello": "bob"}))
        .await
        .expect("alice → bob (same ns) should succeed");

    let r = ipc
        .send(alice, carol, serde_json::json!({"leak": true}))
        .await;
    match r {
        Err(IpcError::AgentNotFound(id)) => assert_eq!(id, carol),
        other => panic!("expected AgentNotFound, got {:?}", other),
    }

    gate.add_agent_namespace(alice, 200);
    ipc.send(alice, carol, serde_json::json!({"now visible": true}))
        .await
        .expect("after joining team-b, alice → carol should succeed");
}

/// LIVE-PATH cgroup enforcement: a standard agent gets its configured
/// per-agent concurrent-tool limit while `full-access` remains unlimited.
#[tokio::test]
async fn live_create_path_enforces_per_agent_tool_concurrency() {
    use kernel::{AgentConfig, AgentKernelImpl};

    let budgets = kernel::config::BudgetConfig {
        max_concurrent_tool_calls: 1,
        ..Default::default()
    };
    let context = std::sync::Arc::new(kernel::context::SqliteContextManager::in_memory().unwrap());
    let kernel =
        AgentKernelImpl::with_context_manager(context, &budgets, false, &[]).expect("kernel new");
    let cfg = |name: &str, profile: &str| AgentConfig {
        name: name.into(),
        task: "test".into(),
        llm_provider: "stub".into(),
        permission_profile: profile.into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: None,
    };

    // "standard" receives one per-agent slot.
    let std_agent = kernel
        .create_agent_full(cfg("std", "standard"))
        .await
        .unwrap();
    let held = kernel.syscall_gate.acquire_tool_call(std_agent.id).unwrap();
    let denied = kernel.syscall_gate.acquire_tool_call(std_agent.id);
    assert!(
        matches!(denied, Err(GateDenial::CgroupToolLimit)),
        "standard agent's second concurrent tool call must be denied"
    );
    drop(held);

    // "full-access" has no structural concurrency ceiling.
    let fa = kernel
        .create_agent_full(cfg("fa", "full-access"))
        .await
        .unwrap();
    let first = kernel.syscall_gate.acquire_tool_call(fa.id).unwrap();
    let second = kernel.syscall_gate.acquire_tool_call(fa.id).unwrap();
    drop((first, second));
}

#[tokio::test]
async fn live_cgroup_hierarchy_applies_default_elevated_full_and_custom_profiles() {
    use kernel::{AgentConfig, AgentKernelImpl};

    let budgets = kernel::config::BudgetConfig {
        agent_tokens_per_min: 100,
        tenant_tokens_per_min: 200,
        max_concurrent_tool_calls: 3,
        ..Default::default()
    };
    let context = std::sync::Arc::new(kernel::context::SqliteContextManager::in_memory().unwrap());
    let kernel =
        AgentKernelImpl::with_context_manager(context, &budgets, false, &[]).expect("kernel");
    let cfg = |profile: &str| AgentConfig {
        name: profile.into(),
        task: "inspect hierarchy".into(),
        llm_provider: "stub".into(),
        permission_profile: profile.into(),
        priority: kernel::Priority::default(),
        sandbox_config: None,
    };

    for (profile, token_limit, tool_limit) in [
        ("standard", 100, 3),
        ("elevated", 400, 3),
        ("full-access", 0, 0),
        ("custom/profile~x", 100, 3),
    ] {
        let agent = kernel.create_agent_full(cfg(profile)).await.unwrap();
        let leaf_id = kernel.syscall_gate.agent_info(agent.id).unwrap().cgroup;
        let leaf = kernel.cgroups.get(leaf_id).unwrap();
        assert_eq!(leaf.limits.tokens_per_min, token_limit);
        assert_eq!(leaf.limits.max_concurrent_tool_calls, tool_limit);
        assert!(leaf.quota_scope.ends_with(&format!("/agent/{}", agent.id)));

        let profile_group = kernel.cgroups.get(leaf.parent.unwrap()).unwrap();
        assert_eq!(profile_group.limits.tokens_per_min, 0);
        assert!(profile_group.quota_scope.contains("/profile/"));
        if profile == "custom/profile~x" {
            assert!(
                profile_group
                    .quota_scope
                    .ends_with("/profile/custom~1profile~0x"),
                "custom profile segments must be collision-safe"
            );
        }

        let tenant_group = kernel.cgroups.get(profile_group.parent.unwrap()).unwrap();
        assert_eq!(tenant_group.quota_scope, "/tenant/default");
        assert_eq!(tenant_group.limits.tokens_per_min, 200);
        assert_eq!(tenant_group.parent, Some(kernel.cgroups.root()));
    }
}

/// Shutdown frees CFS run-queue entries — previously `runnable_count` only ever
/// grew because agents were enqueued at creation and never dequeued.
#[tokio::test]
async fn shutdown_dequeues_agents_from_cfs() {
    use kernel::{AgentConfig, AgentKernelImpl};

    let kernel = AgentKernelImpl::new().expect("kernel new");
    let cfg = |name: &str| AgentConfig {
        name: name.into(),
        task: "test".into(),
        llm_provider: "stub".into(),
        permission_profile: "standard".into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: None,
    };
    for i in 0..3 {
        kernel
            .create_agent_full(cfg(&format!("a{i}")))
            .await
            .unwrap();
    }
    assert_eq!(kernel.os.cfs.lock().await.runnable_count(), 3);

    kernel.shutdown().await.unwrap();
    assert_eq!(
        kernel.os.cfs.lock().await.runnable_count(),
        0,
        "shutdown should dequeue every agent from the CFS run queue"
    );
}

/// #10/#11/#15/#16: the live kernel registers the extended toolset, the gate
/// classifies deletion as requiring CAP_FILE_DELETE (distinct from write), and
/// the transactional `edit` op actually rewrites a file through the broker.
#[tokio::test]
async fn live_path_extended_tools_edit_and_delete_capability() {
    use kernel::{AgentConfig, AgentKernelImpl};

    let kernel = AgentKernelImpl::new().expect("kernel new");

    // #11/#15: advanced + git + edit tools are registered on the live kernel.
    for t in [
        "browse_url",
        "git_commit",
        "git_diff",
        "edit_file",
        "create_file",
        "delete_file",
    ] {
        assert!(
            kernel.tool_registry.has_tool(t),
            "kernel should register {t}"
        );
    }

    let cfg = |name: &str, profile: &str| AgentConfig {
        name: name.into(),
        task: "test".into(),
        llm_provider: "stub".into(),
        permission_profile: profile.into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: None,
    };

    // #16: delete_file requires CAP_FILE_DELETE — "standard" lacks it, so the
    // gate denies; "full-access" has every cap, so the gate allows.
    let std_agent = kernel
        .create_agent_full(cfg("std", "standard"))
        .await
        .unwrap();
    let denied = kernel
        .syscall_gate
        .check_tool_call(std_agent.id, "delete_file", "/x", 10)
        .await;
    assert!(
        matches!(denied, Err(GateDenial::MissingCapability(_))),
        "standard agent delete_file should be denied (no CAP_FILE_DELETE), got {denied:?}"
    );
    let dir = std::env::temp_dir().join(format!("edit_it_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut fa_config = cfg("fa", "full-access");
    fa_config.sandbox_config = Some(kernel::SandboxConfig {
        workspace_dir: dir.clone(),
        allowed_network_hosts: Some(Vec::new()),
        max_disk_usage_bytes: Some(1024 * 1024),
        max_memory_bytes: None,
        isolation_level: kernel::IsolationLevel::Filesystem,
        container_image: None,
    });
    let fa = kernel.create_agent_full(fa_config).await.unwrap();
    kernel
        .approve_tool_call(
            fa.id,
            "delete_file",
            &serde_json::json!({"path": "/x"}),
            kernel::tools::ApprovalPolicy::User,
        )
        .unwrap();
    let (_prepared, delete_slot) = kernel
        .tool_registry
        .authorize_and_acquire_call(
            &kernel.syscall_gate,
            fa.id,
            "delete_file",
            &serde_json::json!({"path": "/x"}),
        )
        .await
        .expect("the exact approved delete declaration should be admitted");
    drop(delete_slot);

    // #15: the edit op rewrites a real file via the transactional EditTransaction
    // engine, through the resource broker (full-access bypasses MAC approval).
    let file = dir.join("f.txt");
    std::fs::write(&file, "hello world").unwrap();
    let resp = execute_kernel_tool(
        &kernel,
        fa.id,
        "edit_file",
        serde_json::json!({
            "path": file.to_str().unwrap(),
            "search": "world",
            "replace": "rust"
        }),
    )
    .await
    .unwrap();
    assert!(
        resp.success,
        "edit op should succeed: {:?}",
        resp.error.as_deref()
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello rust");
    std::fs::remove_dir_all(&dir).ok();
}

/// #38: creating more agents than `MAX_CONCURRENT_AGENTS` (=10) must not block
/// or fail. Creation is admission to the system (non-blocking); the
/// concurrent-execution gate applies per turn, not at creation. Before the fix
/// the 11th `create_agent_full` queued on the priority scheduler, waited ~10s,
/// then returned `QueueFull` — so this loop would have errored (and crawled).
#[tokio::test]
async fn live_path_bulk_create_does_not_stall_on_scheduler() {
    use kernel::scheduler::AgentScheduler;
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    for i in 0..25 {
        let h = kernel
            .create_agent_full(agent_cfg(&format!("a{i}"), "standard"))
            .await;
        assert!(
            h.is_ok(),
            "create #{i} should succeed without stalling: {h:?}"
        );
    }
    // All 25 are admitted but none are executing → no running slots consumed.
    let status = kernel.scheduler.get_queue_status();
    assert_eq!(status.running_agents, 0);
    assert_eq!(status.queued_agents, 25);
}

fn agent_cfg(name: &str, profile: &str) -> kernel::AgentConfig {
    kernel::AgentConfig {
        name: name.into(),
        task: "test".into(),
        llm_provider: "stub".into(),
        permission_profile: profile.into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: None,
    }
}

/// #6: agents created through the live path are MAC-labelled `profile:<profile>`,
/// so an enforcing policy denies on the real `check_tool_call` path — the MAC
/// stage of the gate is no longer inert. (A "standard" agent HAS CAP_FILE_WRITE,
/// so capability passes and MAC is what actually denies the write.)
#[tokio::test]
async fn live_path_mac_denies_by_profile_label() {
    use kernel::mac::PolicyRule;
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    kernel.syscall_gate.set_mac_enforcing(true).await;
    kernel
        .syscall_gate
        .load_mac_policy(vec![
            PolicyRule {
                subject: "profile:standard".into(),
                action: "write".into(),
                object: "*".into(),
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

    let agent = kernel
        .create_agent_full(agent_cfg("a", "standard"))
        .await
        .unwrap();
    let denied = kernel
        .syscall_gate
        .check_tool_call(agent.id, "write_file", "/tmp/x", 5)
        .await;
    assert!(
        matches!(denied, Err(GateDenial::MacDeny { .. })),
        "MAC should deny write for profile:standard, got {denied:?}"
    );
    // Reads are allowed by the catch-all rule.
    assert!(kernel
        .syscall_gate
        .check_tool_call(agent.id, "read_file", "/tmp/x", 5)
        .await
        .is_ok());
}

/// #20: MAC rules can target concrete resource paths/URLs by glob (not just
/// pre-assigned labels). Through the live gate, a `/etc/**` deny rule blocks a
/// write to a real path the kernel never labelled, while a sibling path is
/// allowed by the catch-all — proving the object field is matched against the
/// raw resource string the executor passes in.
#[tokio::test]
async fn live_path_mac_denies_by_path_glob() {
    use kernel::mac::PolicyRule;
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    kernel.syscall_gate.set_mac_enforcing(true).await;
    kernel
        .syscall_gate
        .load_mac_policy(vec![
            PolicyRule {
                subject: "*".into(),
                action: "write".into(),
                object: "/etc/**".into(),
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

    let agent = kernel
        .create_agent_full(agent_cfg("a", "standard"))
        .await
        .unwrap();

    // Write under /etc → denied purely by the raw-path glob (no resource label).
    let denied = kernel
        .syscall_gate
        .check_tool_call(agent.id, "write_file", "/etc/ssl/key", 5)
        .await;
    assert!(
        matches!(denied, Err(GateDenial::MacDeny { .. })),
        "write under /etc should be denied by glob, got {denied:?}"
    );

    // Write elsewhere → allowed by the catch-all.
    assert!(kernel
        .syscall_gate
        .check_tool_call(agent.id, "write_file", "/home/u/file", 5)
        .await
        .is_ok());

    // Reading /etc is fine — the deny rule is scoped to the write action.
    assert!(kernel
        .syscall_gate
        .check_tool_call(agent.id, "read_file", "/etc/passwd", 5)
        .await
        .is_ok());
}

/// #17: a MAC `audit` decision is "allow but log". Through the live gate, an
/// audited tool call proceeds (not denied) AND lands in the observability
/// activity log as a `mac_audit` action, because the kernel wires its
/// observability engine in as the gate's audit sink. A denial is recorded too
/// (`mac_deny`), so the audit trail covers both outcomes.
#[tokio::test]
async fn live_path_audit_decision_lands_in_activity_log() {
    use kernel::mac::PolicyRule;
    use kernel::observability::ObservabilityEngine;
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    kernel.syscall_gate.set_mac_enforcing(true).await;
    kernel
        .syscall_gate
        .load_mac_policy(vec![
            // Audit (allow + log) every write by a standard-profile agent.
            PolicyRule {
                subject: "profile:standard".into(),
                action: "write".into(),
                object: "*".into(),
                decision: "audit".into(),
            },
            // Deny network.
            PolicyRule {
                subject: "profile:standard".into(),
                action: "net".into(),
                object: "*".into(),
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

    let agent = kernel
        .create_agent_full(agent_cfg("a", "standard"))
        .await
        .unwrap();

    // Audited write is allowed (not a denial).
    assert!(kernel
        .syscall_gate
        .check_tool_call(agent.id, "write_file", "/tmp/out", 5)
        .await
        .is_ok());
    assert_eq!(kernel.syscall_gate.stats().audited, 1);

    // Denied network call.
    assert!(matches!(
        kernel
            .syscall_gate
            .check_tool_call(agent.id, "http_get", "https://x", 5)
            .await,
        Err(GateDenial::MacDeny { .. })
    ));

    // Both events are now in the agent's activity log.
    let log = kernel.observability.get_activity_log(agent.id, None);
    assert!(
        log.iter().any(|a| a.action_type == "mac_audit"),
        "audited write should be logged as mac_audit; log = {log:?}"
    );
    assert!(
        log.iter().any(|a| a.action_type == "mac_deny"),
        "denied net call should be logged as mac_deny; log = {log:?}"
    );
}

/// #18: `from_config` wires `mac_enforcing` + `mac_rules` into the gate, so MAC
/// is operator-controllable on the shipped binary (not just in tests).
#[tokio::test]
async fn from_config_enables_mac_enforcement() {
    use kernel::config::Config;
    use kernel::mac::PolicyRule;
    use kernel::AgentKernelImpl;

    let dir = std::env::temp_dir().join(format!("mac_cfg_{}", uuid::Uuid::new_v4()));
    let config = Config {
        data_dir: dir.clone(),
        mac_enforcing: true,
        mac_rules: vec![
            PolicyRule {
                subject: "profile:standard".into(),
                action: "write".into(),
                object: "*".into(),
                decision: "deny".into(),
            },
            PolicyRule {
                subject: "*".into(),
                action: "*".into(),
                object: "*".into(),
                decision: "allow".into(),
            },
        ],
        ..Config::default()
    };

    let kernel = AgentKernelImpl::from_config(&config).expect("from_config");
    let agent = kernel
        .create_agent_full(agent_cfg("a", "standard"))
        .await
        .unwrap();
    let denied = kernel
        .syscall_gate
        .check_tool_call(agent.id, "write_file", "/tmp/x", 5)
        .await;
    assert!(
        matches!(denied, Err(GateDenial::MacDeny { .. })),
        "from_config-loaded MAC policy should deny, got {denied:?}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// #12: two agents exchange a message through the `send_agent_message` /
/// `check_inbox` tools, routed by the resource broker to the IpcManager. This
/// activates the IPC subsystem as agent-callable tools (same-namespace delivery;
/// the gate's namespace isolation still governs cross-namespace sends).
#[tokio::test]
async fn live_path_agents_message_via_ipc_tools() {
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    let a = kernel
        .create_agent_full(agent_cfg("a", "standard"))
        .await
        .unwrap();
    let b = kernel
        .create_agent_full(agent_cfg("b", "standard"))
        .await
        .unwrap();
    assert!(kernel.tool_registry.has_tool("send_agent_message"));
    assert!(kernel.tool_registry.has_tool("check_inbox"));

    // A → B through the complete gate → broker → IPC provider path.
    assert!(
        execute_kernel_tool(
            &kernel,
            a.id,
            "send_agent_message",
            serde_json::json!({"to": b.id.to_string(), "message": {"hi": "there"}}),
        )
        .await
        .unwrap()
        .success
    );

    // B checks its inbox and receives A's message.
    let resp2 = execute_kernel_tool(&kernel, b.id, "check_inbox", serde_json::json!({}))
        .await
        .unwrap();
    assert!(resp2.success);
    assert_eq!(resp2.data["from"], a.id.to_string());
    assert_eq!(resp2.data["payload"]["hi"], "there");

    // A's own inbox is empty — returns gracefully, not an error.
    let resp3 = execute_kernel_tool(&kernel, a.id, "check_inbox", serde_json::json!({}))
        .await
        .unwrap();
    assert!(resp3.success);
    assert_eq!(resp3.data["empty"], true);
}

/// #25: A delegates a task to B through `delegate_task` (routed via
/// `IpcManager::delegate`); B sees the delegation in its inbox; the task status
/// tracks Pending → Completed once B completes it. All through the tool path.
#[tokio::test]
async fn live_path_delegation_lifecycle_via_ipc_tools() {
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    let a = kernel
        .create_agent_full(agent_cfg("a", "standard"))
        .await
        .unwrap();
    let b = kernel
        .create_agent_full(agent_cfg("b", "standard"))
        .await
        .unwrap();

    // Helper: run a tool for `agent` and return the ResourceResponse.
    async fn run(
        kernel: &AgentKernelImpl,
        agent: uuid::Uuid,
        name: &str,
        args: serde_json::Value,
    ) -> kernel::resources::ResourceResponse {
        execute_kernel_tool(kernel, agent, name, args)
            .await
            .unwrap()
    }

    // A delegates a task to B.
    let resp = run(
        &kernel,
        a.id,
        "delegate_task",
        serde_json::json!({"to": b.id.to_string(), "task": "summarize the logs"}),
    )
    .await;
    assert!(resp.success);
    let task_id = resp.data["task_id"].as_str().unwrap().to_string();

    // B finds the delegation message in its inbox.
    let inbox = run(&kernel, b.id, "check_inbox", serde_json::json!({})).await;
    assert_eq!(inbox.data["payload"]["type"], "delegation");
    assert_eq!(inbox.data["payload"]["task_id"], task_id);

    // Status starts Pending.
    let st = run(
        &kernel,
        a.id,
        "delegation_status",
        serde_json::json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(st.data["status"], "pending");

    // B completes the task; status becomes Completed.
    assert!(
        run(
            &kernel,
            b.id,
            "complete_delegation",
            serde_json::json!({"task_id": task_id})
        )
        .await
        .success
    );
    let st2 = run(
        &kernel,
        a.id,
        "delegation_status",
        serde_json::json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(st2.data["status"], "completed");
}

/// Delegation authorization (hardening): knowing a task_id is not enough.
/// Through the tool path, an agent that is not a party to a delegation can
/// neither read its status (sees "unknown") nor complete it (denied), even
/// though it shares the default namespace with the parties. Only the assignee
/// may complete.
#[tokio::test]
async fn live_path_delegation_authz_rejects_non_parties() {
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    let a = kernel
        .create_agent_full(agent_cfg("a", "standard"))
        .await
        .unwrap();
    let b = kernel
        .create_agent_full(agent_cfg("b", "standard"))
        .await
        .unwrap();
    let c = kernel
        .create_agent_full(agent_cfg("c", "standard"))
        .await
        .unwrap();

    async fn run(
        kernel: &AgentKernelImpl,
        agent: uuid::Uuid,
        name: &str,
        args: serde_json::Value,
    ) -> kernel::resources::ResourceResponse {
        execute_kernel_tool(kernel, agent, name, args)
            .await
            .unwrap()
    }

    // a → b delegation.
    let task_id = run(
        &kernel,
        a.id,
        "delegate_task",
        serde_json::json!({"to": b.id.to_string(), "task": "do it"}),
    )
    .await
    .data["task_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Outsider c cannot read the status (non-party → "unknown", no leak).
    let st = run(
        &kernel,
        c.id,
        "delegation_status",
        serde_json::json!({"task_id": task_id}),
    )
    .await;
    assert_eq!(st.data["status"], "unknown");

    // Outsider c cannot complete it (knowing the id is not authorization).
    let bad = run(
        &kernel,
        c.id,
        "complete_delegation",
        serde_json::json!({"task_id": task_id}),
    )
    .await;
    assert!(!bad.success, "non-party must not complete a delegation");

    // The delegator a is a party but not the assignee → still cannot complete.
    let bad2 = run(
        &kernel,
        a.id,
        "complete_delegation",
        serde_json::json!({"task_id": task_id}),
    )
    .await;
    assert!(!bad2.success, "delegator (non-assignee) must not complete");

    // The assignee b can complete.
    assert!(
        run(
            &kernel,
            b.id,
            "complete_delegation",
            serde_json::json!({"task_id": task_id})
        )
        .await
        .success
    );
}

/// #33: discover_agents returns the live directory, and send_agent_message
/// resolves a peer by NAME (not just UUID) and delivers.
#[tokio::test]
async fn live_path_discovery_and_name_addressing() {
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    let alice = kernel
        .create_agent_full(agent_cfg("alice", "standard"))
        .await
        .unwrap();
    let bob = kernel
        .create_agent_full(agent_cfg("bob", "standard"))
        .await
        .unwrap();

    async fn run(
        kernel: &AgentKernelImpl,
        agent: uuid::Uuid,
        name: &str,
        args: serde_json::Value,
    ) -> Result<kernel::resources::ResourceResponse, kernel::ResourceError> {
        execute_kernel_tool(kernel, agent, name, args).await
    }

    // discover_agents lists both agents by name.
    let disc = run(&kernel, alice.id, "discover_agents", serde_json::json!({}))
        .await
        .unwrap();
    let names: Vec<String> = disc.data["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"alice".to_string()) && names.contains(&"bob".to_string()));

    // alice messages "bob" BY NAME → resolved to bob's id and delivered.
    assert!(
        run(
            &kernel,
            alice.id,
            "send_agent_message",
            serde_json::json!({"to": "bob", "message": {"ping": 1}})
        )
        .await
        .unwrap()
        .success
    );
    let inbox = run(&kernel, bob.id, "check_inbox", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(inbox.data["from"], alice.id.to_string());
    assert_eq!(inbox.data["payload"]["ping"], 1);

    // An unknown name does not silently succeed.
    let bad = run(
        &kernel,
        alice.id,
        "send_agent_message",
        serde_json::json!({"to": "nobody", "message": {}}),
    )
    .await;
    assert!(
        !bad.map(|r| r.success).unwrap_or(false),
        "unknown recipient name must not succeed"
    );
}

/// #29: agents created in different namespace groups are isolated — same-group
/// messaging delivers, cross-group messaging is denied (like a non-existent
/// agent). Ungrouped agents (create_agent_full) still share the default ns.
#[tokio::test]
async fn live_path_namespace_isolation_between_groups() {
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");
    let alice = kernel
        .create_agent_in_namespace(agent_cfg("alice", "standard"), "team-a")
        .await
        .unwrap();
    let bob = kernel
        .create_agent_in_namespace(agent_cfg("bob", "standard"), "team-a")
        .await
        .unwrap();
    let eve = kernel
        .create_agent_in_namespace(agent_cfg("eve", "standard"), "team-b")
        .await
        .unwrap();

    async fn send(
        kernel: &AgentKernelImpl,
        from: uuid::Uuid,
        to: uuid::Uuid,
        body: serde_json::Value,
    ) -> Result<kernel::resources::ResourceResponse, kernel::ResourceError> {
        execute_kernel_tool(
            kernel,
            from,
            "send_agent_message",
            serde_json::json!({"to": to.to_string(), "message": body}),
        )
        .await
    }
    async fn inbox(kernel: &AgentKernelImpl, who: uuid::Uuid) -> serde_json::Value {
        execute_kernel_tool(kernel, who, "check_inbox", serde_json::json!({}))
            .await
            .unwrap()
            .data
    }

    // Same group (team-a): alice → bob delivers.
    assert!(
        send(&kernel, alice.id, bob.id, serde_json::json!({"x": 1}))
            .await
            .unwrap()
            .success
    );
    // Different group (team-a → team-b): alice → eve is isolated.
    let cross = send(&kernel, alice.id, eve.id, serde_json::json!({"x": 2})).await;
    assert!(
        !cross.map(|r| r.success).unwrap_or(false),
        "cross-group send must be denied"
    );

    // bob got alice's message; eve got nothing.
    assert_eq!(inbox(&kernel, bob.id).await["payload"]["x"], 1);
    assert_eq!(inbox(&kernel, eve.id).await["empty"], true);

    // discover_agents is namespace-scoped: alice (team-a) sees bob, not eve.
    let disc = execute_kernel_tool(&kernel, alice.id, "discover_agents", serde_json::json!({}))
        .await
        .unwrap()
        .data;
    let names: Vec<String> = disc["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap().to_string())
        .collect();
    assert!(
        names.contains(&"bob".to_string()),
        "alice should discover same-group bob"
    );
    assert!(
        !names.contains(&"eve".to_string()),
        "alice must NOT discover cross-group eve"
    );
}

/// Tool namespace-tagging: a tool registered to a group via `register_group_tool`
/// is visible only to that group's agents. The gate's namespace-visibility check
/// (step 0) denies callers outside the group with `NotInNamespace`, while
/// untagged built-ins stay global. This makes the gate's tool-isolation path
/// load-bearing on the live path (previously no tool was ever tagged).
#[tokio::test]
async fn live_path_group_scoped_tool_isolation() {
    use kernel::resources::ResourceType;
    use kernel::tools::{SecurityAction, ToolBinding, ToolSecurity};
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().expect("kernel new");

    // A tool private to team-a.
    kernel
        .register_group_tool(
            "team-a",
            ToolBinding {
                name: "team_a_secret".into(),
                description: "team-a only".into(),
                parameters_schema: serde_json::json!({
                    "type": "object",
                    "properties": {"path": {"type": "string"}},
                    "required": ["path"]
                }),
                resource_type: ResourceType::Filesystem,
                operation: "read".into(),
                security: ToolSecurity::argument(SecurityAction::Read, "path"),
            },
        )
        .unwrap();

    let alice = kernel
        .create_agent_in_namespace(agent_cfg("alice", "standard"), "team-a")
        .await
        .unwrap();
    let eve = kernel
        .create_agent_in_namespace(agent_cfg("eve", "standard"), "team-b")
        .await
        .unwrap();
    let carol = kernel
        .create_agent_full(agent_cfg("carol", "standard"))
        .await
        .unwrap();
    let security = kernel.tool_registry.security("team_a_secret").unwrap();

    // Same group → passes the namespace gate (no NotInNamespace).
    assert!(
        !matches!(
            kernel
                .syscall_gate
                .check_tool_call_declared(alice.id, "team_a_secret", "x", 5, &security)
                .await,
            Err(GateDenial::NotInNamespace { .. })
        ),
        "team-a agent must see the team-a tool"
    );

    // Different group → denied as not visible.
    assert!(
        matches!(
            kernel
                .syscall_gate
                .check_tool_call_declared(eve.id, "team_a_secret", "x", 5, &security)
                .await,
            Err(GateDenial::NotInNamespace { .. })
        ),
        "team-b agent must NOT see the team-a tool"
    );

    // Ungrouped agent (default namespace) → also denied.
    assert!(
        matches!(
            kernel
                .syscall_gate
                .check_tool_call_declared(carol.id, "team_a_secret", "x", 5, &security)
                .await,
            Err(GateDenial::NotInNamespace { .. })
        ),
        "ungrouped agent must NOT see the team-a tool"
    );

    // An untagged built-in stays global — every agent can call it.
    for who in [alice.id, eve.id, carol.id] {
        assert!(
            !matches!(
                kernel
                    .syscall_gate
                    .check_tool_call(who, "read_file", "/etc/hosts", 5)
                    .await,
                Err(GateDenial::NotInNamespace { .. })
            ),
            "untagged built-in must remain globally visible"
        );
    }
}

// ---------------------------------------------------------------------------
// Run mode (lockdown) and plan approval.
//
// Gate order: declaration → namespace → run mode → capability → MAC →
// approval → cgroup membership.
// ---------------------------------------------------------------------------

/// In research mode a changing tool is refused with its own denial even though
/// the agent holds every capability and MAC allows everything; read-only tools
/// still pass.
#[tokio::test]
async fn research_mode_denies_changing_tools_regardless_of_capabilities() {
    let (gate, _cg) = fresh_gate();
    let kid = uuid::Uuid::new_v4();
    gate.register_agent(kid, CapabilitySet::all(), None);
    gate.enter_research_mode(kid, "conv-1").unwrap();

    for tool in [
        "write_file",
        "edit_file",
        "create_directory",
        "memory_store",
    ] {
        match gate.check_tool_call(kid, tool, "/tmp/x", 5).await {
            Err(GateDenial::ChangeRequiresPlanApproval { tool: denied }) => {
                assert_eq!(denied, tool)
            }
            other => panic!("{tool} must wait for plan approval, got {other:?}"),
        }
    }
    gate.check_tool_call(kid, "read_file", "/tmp/x", 5)
        .await
        .expect("read-only tools run in research mode");

    let stats = gate.stats();
    assert_eq!(stats.denied_approval, 4);
    assert_eq!(stats.denied_capability, 0);
    assert_eq!(stats.denied_mac, 0);
    assert_eq!(stats.allowed, 1);
}

/// Ordering: namespace → run mode → capability → MAC → approval.
#[tokio::test]
async fn run_mode_sits_between_namespace_and_capability() {
    // Namespace wins over run mode: a hidden tool stays hidden.
    let (gate, _cg) = fresh_gate();
    gate.register_tool_namespace("write_file", 42);
    let outsider = uuid::Uuid::new_v4();
    gate.register_agent(outsider, CapabilitySet::all(), None);
    gate.enter_research_mode(outsider, "conv-1").unwrap();
    assert!(matches!(
        gate.check_tool_call(outsider, "write_file", "/tmp/x", 5)
            .await,
        Err(GateDenial::NotInNamespace { .. })
    ));

    // Run mode wins over capability: an agent with no capabilities is told
    // the plan is not approved, not that it lacks CAP_FILE_WRITE.
    let (gate, _cg) = fresh_gate();
    let powerless = uuid::Uuid::new_v4();
    gate.register_agent(powerless, CapabilitySet::none(), None);
    gate.enter_research_mode(powerless, "conv-1").unwrap();
    assert!(matches!(
        gate.check_tool_call(powerless, "write_file", "/tmp/x", 5)
            .await,
        Err(GateDenial::ChangeRequiresPlanApproval { .. })
    ));
    // ...and once the plan is approved the capability check still applies.
    gate.record_plan(powerless, "conv-1", 1, "sha256:aa")
        .unwrap();
    gate.approve_plan(powerless, "conv-1", 1, "sha256:aa")
        .unwrap();
    assert!(matches!(
        gate.check_tool_call(powerless, "write_file", "/tmp/x", 5)
            .await,
        Err(GateDenial::MissingCapability(_))
    ));

    // Run mode wins over MAC and over per-tool approval.
    let (gate, _cg) = fresh_gate();
    let kid = uuid::Uuid::new_v4();
    let pid = gate.register_agent(kid, CapabilitySet::all(), None);
    gate.set_mac_enforcing(true).await;
    gate.label_mac_agent(pid, "confined".into()).await;
    gate.load_mac_policy(vec![PolicyRule {
        subject: "confined".into(),
        action: "*".into(),
        object: "*".into(),
        decision: "deny".into(),
    }])
    .await;
    gate.enter_research_mode(kid, "conv-1").unwrap();
    for tool in ["write_file", "run_command", "delete_file"] {
        assert!(
            matches!(
                gate.check_tool_call(kid, tool, "/tmp/x", 5).await,
                Err(GateDenial::ChangeRequiresPlanApproval { .. })
            ),
            "{tool}"
        );
    }
    // With the plan approved, MAC is next; with MAC out of the way, the
    // per-tool approval is next.
    gate.record_plan(kid, "conv-1", 1, "sha256:aa").unwrap();
    gate.approve_plan(kid, "conv-1", 1, "sha256:aa").unwrap();
    assert!(matches!(
        gate.check_tool_call(kid, "run_command", "/tmp/x", 5).await,
        Err(GateDenial::MacDeny { .. })
    ));
    gate.set_mac_enforcing(false).await;
    assert!(matches!(
        gate.check_tool_call(kid, "run_command", "/tmp/x", 5).await,
        Err(GateDenial::ApprovalRequired { .. })
    ));
    gate.check_tool_call(kid, "write_file", "/tmp/x", 5)
        .await
        .expect("an approved plan admits changing tools");
}

/// The approval is bound to one plan: a new version or digest revokes it, and
/// an approval for a plan other than the recorded one is refused.
#[tokio::test]
async fn plan_approval_is_bound_to_version_and_digest() {
    use kernel::syscall_gate::{PlanApprovalError, RunMode};

    let (gate, _cg) = fresh_gate();
    let kid = uuid::Uuid::new_v4();
    gate.register_agent(kid, CapabilitySet::all(), None);

    // No run mode: the stage does not apply and nothing can be approved.
    assert!(gate.run_mode(kid).is_none());
    gate.check_tool_call(kid, "write_file", "/tmp/x", 5)
        .await
        .unwrap();
    assert_eq!(
        gate.approve_plan(kid, "conv-1", 1, "sha256:aa"),
        Err(PlanApprovalError::NoRunMode(kid))
    );

    gate.enter_research_mode(kid, "conv-1").unwrap();
    assert_eq!(
        gate.approve_plan(kid, "conv-1", 1, "sha256:aa"),
        Err(PlanApprovalError::NoPlan)
    );
    gate.record_plan(kid, "conv-1", 1, "sha256:aa").unwrap();
    assert_eq!(
        gate.approve_plan(kid, "conv-1", 2, "sha256:aa"),
        Err(PlanApprovalError::PlanMismatch)
    );
    assert_eq!(
        gate.approve_plan(kid, "conv-1", 1, "sha256:bb"),
        Err(PlanApprovalError::PlanMismatch)
    );
    assert_eq!(
        gate.approve_plan(kid, "other", 1, "sha256:aa"),
        Err(PlanApprovalError::ConversationMismatch)
    );
    assert_eq!(gate.run_mode(kid).unwrap().mode, RunMode::Research);

    gate.approve_plan(kid, "conv-1", 1, "sha256:aa").unwrap();
    assert_eq!(gate.run_mode(kid).unwrap().mode, RunMode::Execute);
    gate.check_tool_call(kid, "write_file", "/tmp/x", 5)
        .await
        .unwrap();

    // Re-recording the identical plan keeps the approval.
    gate.record_plan(kid, "conv-1", 1, "sha256:aa").unwrap();
    assert_eq!(gate.run_mode(kid).unwrap().mode, RunMode::Execute);

    // Editing the plan revokes it.
    gate.record_plan(kid, "conv-1", 2, "sha256:cc").unwrap();
    assert_eq!(gate.run_mode(kid).unwrap().mode, RunMode::Research);
    assert!(matches!(
        gate.check_tool_call(kid, "write_file", "/tmp/x", 5).await,
        Err(GateDenial::ChangeRequiresPlanApproval { .. })
    ));
    // The old approval cannot be replayed for the new plan.
    assert_eq!(
        gate.approve_plan(kid, "conv-1", 1, "sha256:aa"),
        Err(PlanApprovalError::PlanMismatch)
    );
    gate.approve_plan(kid, "conv-1", 2, "sha256:cc").unwrap();
    assert!(gate.revoke_plan_approval(kid));
    assert!(matches!(
        gate.check_tool_call(kid, "write_file", "/tmp/x", 5).await,
        Err(GateDenial::ChangeRequiresPlanApproval { .. })
    ));
}

/// A sub-agent may change state only while it holds a step delegation from an
/// agent whose plan approval is still in force.
#[tokio::test]
async fn step_delegation_follows_the_parents_approval() {
    use kernel::syscall_gate::PlanApprovalError;

    let (gate, _cg) = fresh_gate();
    let parent = uuid::Uuid::new_v4();
    let child = uuid::Uuid::new_v4();
    gate.register_agent(parent, CapabilitySet::all(), None);
    gate.register_agent(child, CapabilitySet::all(), None);
    gate.enter_research_mode(parent, "conv-1").unwrap();
    gate.enter_research_mode(child, "conv-1").unwrap();
    gate.record_plan(parent, "conv-1", 1, "sha256:aa").unwrap();

    // No approval yet: nothing to delegate.
    assert_eq!(
        gate.delegate_plan_step(parent, child, "s1"),
        Err(PlanApprovalError::NotApproved)
    );
    let denied = |gate: Arc<SyscallGate>| async move {
        matches!(
            gate.check_tool_call(child, "write_file", "/tmp/x", 5).await,
            Err(GateDenial::ChangeRequiresPlanApproval { .. })
        )
    };
    assert!(denied(gate.clone()).await);

    gate.approve_plan(parent, "conv-1", 1, "sha256:aa").unwrap();
    // The parent's approval alone does not unlock the child.
    assert!(denied(gate.clone()).await);
    gate.delegate_plan_step(parent, child, "s1").unwrap();
    gate.check_tool_call(child, "write_file", "/tmp/x", 5)
        .await
        .expect("a delegated step may change state");
    assert_eq!(
        gate.run_mode(child).unwrap().delegated_from,
        Some((parent, "s1".to_string()))
    );
    // A sub-agent cannot approve anything itself.
    assert!(gate.approve_plan(child, "conv-1", 1, "sha256:aa").is_err());

    // Changing the parent's plan locks the child down at once.
    gate.record_plan(parent, "conv-1", 2, "sha256:bb").unwrap();
    assert!(denied(gate.clone()).await);
    // Approving the new plan does not revive the old delegation.
    gate.approve_plan(parent, "conv-1", 2, "sha256:bb").unwrap();
    assert!(denied(gate.clone()).await);

    gate.delegate_plan_step(parent, child, "s2").unwrap();
    gate.check_tool_call(child, "write_file", "/tmp/x", 5)
        .await
        .unwrap();
    gate.end_plan_step_delegation(child);
    assert!(denied(gate.clone()).await);
}

/// A verification delegation admits exactly one state-changing tool,
/// `run_command`, and only while the parent's plan approval is in force. It
/// never lifts the lockdown for anything else, and it cannot be passed on.
#[tokio::test]
async fn verification_delegation_admits_only_commands_of_an_approved_plan() {
    use kernel::syscall_gate::PlanApprovalError;

    let (gate, _cg) = fresh_gate();
    let parent = uuid::Uuid::new_v4();
    let verifier = uuid::Uuid::new_v4();
    let other = uuid::Uuid::new_v4();
    for agent in [parent, verifier, other] {
        gate.register_agent(agent, CapabilitySet::all(), None);
        gate.enter_research_mode(agent, "conv-1").unwrap();
    }
    gate.record_plan(parent, "conv-1", 1, "sha256:aa").unwrap();
    let locked = |gate: Arc<SyscallGate>, agent, tool: &'static str| async move {
        matches!(
            gate.check_tool_call(agent, tool, "/tmp/x", 5).await,
            Err(GateDenial::ChangeRequiresPlanApproval { .. })
        )
    };

    // No approved plan: no commands for the verifier.
    assert_eq!(
        gate.delegate_verification(parent, verifier),
        Err(PlanApprovalError::NotApproved)
    );
    assert!(locked(gate.clone(), verifier, "run_command").await);

    gate.approve_plan(parent, "conv-1", 1, "sha256:aa").unwrap();
    assert!(locked(gate.clone(), verifier, "run_command").await);
    gate.delegate_verification(parent, verifier).unwrap();
    // The lockdown stage now lets the command through to the next stages:
    // it still needs its own exact approval.
    assert!(matches!(
        gate.check_tool_call(verifier, "run_command", "/tmp/x", 5)
            .await,
        Err(GateDenial::ApprovalRequired { .. })
    ));
    // Everything else that changes state stays refused, for the plan.
    for tool in [
        "write_file",
        "edit_file",
        "create_file",
        "delete_file",
        "apply_patch",
        "git_commit",
        "memory_store",
        "kv_put",
        "send_agent_message",
    ] {
        assert!(locked(gate.clone(), verifier, tool).await, "{tool}");
    }
    gate.check_tool_call(verifier, "read_file", "/tmp/x", 5)
        .await
        .expect("a verifier reads");
    // The verifier is not "approved", cannot approve, and cannot pass its
    // grant (or a step) on to anyone.
    assert!(!gate.run_mode(verifier).unwrap().approved);
    assert!(gate
        .approve_plan(verifier, "conv-1", 1, "sha256:aa")
        .is_err());
    assert_eq!(
        gate.delegate_plan_step(verifier, other, "s1"),
        Err(PlanApprovalError::NotApproved)
    );
    assert_eq!(
        gate.delegate_verification(verifier, other),
        Err(PlanApprovalError::NotApproved)
    );
    assert!(locked(gate.clone(), other, "run_command").await);

    // The grant follows the parent's approval: a plan change ends it, and a
    // new approval does not revive it.
    gate.record_plan(parent, "conv-1", 2, "sha256:bb").unwrap();
    assert!(locked(gate.clone(), verifier, "run_command").await);
    gate.approve_plan(parent, "conv-1", 2, "sha256:bb").unwrap();
    assert!(locked(gate.clone(), verifier, "run_command").await);
    gate.delegate_verification(parent, verifier).unwrap();
    assert!(!locked(gate.clone(), verifier, "run_command").await);
    assert!(gate.revoke_plan_approval(parent));
    assert!(locked(gate.clone(), verifier, "run_command").await);
}

/// Live path: an independent verifier is read-only whatever its parent is
/// allowed, and reads the same workspace.
#[tokio::test]
async fn live_path_a_verifier_is_read_only_even_under_an_approved_plan() {
    use kernel::supervisor::VerifierSpec;
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().unwrap();
    let parent = kernel
        .create_agent_full(agent_cfg("worker", "elevated"))
        .await
        .unwrap()
        .id;
    kernel.enter_research_mode(parent, "conv-1").unwrap();
    kernel
        .record_plan(parent, "conv-1", 1, "sha256:aa")
        .unwrap();
    kernel
        .approve_plan(parent, "conv-1", 1, "sha256:aa")
        .unwrap();
    execute_kernel_tool(
        &kernel,
        parent,
        "write_file",
        serde_json::json!({"path": "note.txt", "content": "hello"}),
    )
    .await
    .expect("the approved parent writes");

    let verifier = kernel
        .spawn_verifier_agent(
            parent,
            VerifierSpec {
                name: "verifier".into(),
                task: "verify".into(),
                llm_provider: None,
                model: None,
            },
        )
        .await
        .unwrap();
    // Locked down although the parent's plan is approved.
    let status = kernel.run_mode(verifier).unwrap();
    assert!(!status.approved);
    assert_eq!(status.delegated_from, None);
    let info = kernel.syscall_gate.agent_info(verifier).unwrap();
    for capability in ["CAP_FILE_WRITE", "CAP_FILE_DELETE"] {
        assert!(
            !info.capabilities.iter().any(|name| name == capability),
            "{:?}",
            info.capabilities
        );
    }
    for (tool, arguments) in [
        (
            "write_file",
            serde_json::json!({"path": "note.txt", "content": "changed"}),
        ),
        ("delete_file", serde_json::json!({"path": "note.txt"})),
        (
            "edit_file",
            serde_json::json!({"path": "note.txt", "old_string": "hello", "new_string": "bye"}),
        ),
        (
            "run_command",
            serde_json::json!({"command": "rm", "args": ["note.txt"]}),
        ),
    ] {
        let error = execute_kernel_tool(&kernel, verifier, tool, arguments)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("plan has not been approved"),
            "{tool}: {error}"
        );
    }
    let read = execute_kernel_tool(
        &kernel,
        verifier,
        "read_file",
        serde_json::json!({"path": "note.txt"}),
    )
    .await
    .expect("the verifier reads the parent's workspace");
    assert!(format!("{read:?}").contains("hello"), "{read:?}");

    // Granted the plan's commands, it still cannot run one without the
    // exact approval of that call, and still cannot write.
    kernel
        .grant_verification_commands(parent, verifier)
        .unwrap();
    let error = execute_kernel_tool(
        &kernel,
        verifier,
        "run_command",
        serde_json::json!({"command": "rm", "args": ["note.txt"]}),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(!error.contains("plan has not been approved"), "{error}");
    let error = execute_kernel_tool(
        &kernel,
        verifier,
        "write_file",
        serde_json::json!({"path": "note.txt", "content": "changed"}),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("plan has not been approved"), "{error}");
    // A model the provider does not serve is refused, not replaced.
    assert!(kernel
        .spawn_verifier_agent(
            parent,
            VerifierSpec {
                name: "verifier-2".into(),
                task: "verify".into(),
                llm_provider: Some("no-such-provider".into()),
                model: Some("no-such-model".into()),
            },
        )
        .await
        .is_err());
}

/// Arguments that satisfy a tool's schema well enough to reach the gate.
fn placeholder_arguments(schema: &serde_json::Value) -> serde_json::Value {
    let mut arguments = serde_json::Map::new();
    let properties = schema.get("properties").and_then(|value| value.as_object());
    let required = schema
        .get("required")
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    for name in required.iter().filter_map(|value| value.as_str()) {
        let kind = properties
            .and_then(|properties| properties.get(name))
            .and_then(|property| property.get("type"))
            .and_then(|kind| kind.as_str())
            .unwrap_or("string");
        let value = match kind {
            "array" => serde_json::json!([]),
            "object" => serde_json::json!({}),
            "boolean" => serde_json::json!(false),
            "integer" | "number" => serde_json::json!(1),
            _ => serde_json::json!("x"),
        };
        arguments.insert(name.to_string(), value);
    }
    serde_json::Value::Object(arguments)
}

/// Live path, every registered tool: in research mode the set of callable
/// tools is a subset of the read-only tools, even for a full-access agent, and
/// the changing tools that reach the gate are refused for the plan, not for a
/// capability.
#[tokio::test]
async fn live_path_research_mode_admits_only_read_only_tools() {
    use kernel::tools::ToolAuthorizationError;
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel
        .create_agent_full(agent_cfg("researcher", "full-access"))
        .await
        .unwrap()
        .id;
    kernel.enter_research_mode(agent, "conv-1").unwrap();

    let mut refused_for_plan = Vec::new();
    for (name, binding) in kernel.tool_registry.binding_catalog() {
        let arguments = placeholder_arguments(&binding.parameters_schema);
        let result = kernel
            .tool_registry
            .authorize_and_acquire_call(&kernel.syscall_gate, agent, &name, &arguments)
            .await;
        let read_only = kernel.tool_registry.is_read_only(&name) == Some(true);
        match result {
            Ok(_) => assert!(read_only, "{name} was admitted in research mode"),
            Err(ToolAuthorizationError::Denied(GateDenial::ChangeRequiresPlanApproval {
                ..
            })) => {
                assert!(!read_only, "{name} is read-only but was refused");
                refused_for_plan.push(name);
            }
            Err(ToolAuthorizationError::Denied(other)) => {
                assert!(
                    read_only,
                    "{name} must be refused for the plan, got {other:?}"
                )
            }
            // The placeholder arguments did not form a valid request.
            Err(ToolAuthorizationError::InvalidDeclaration(_)) => {}
        }
    }
    for expected in [
        "write_file",
        "edit_file",
        "create_file",
        "delete_file",
        "apply_patch",
        "run_command",
        "git_commit",
        "memory_store",
        "kv_put",
        "todo_write",
        "send_agent_message",
        "delegate_task",
    ] {
        assert!(
            refused_for_plan.iter().any(|name| name == expected),
            "{expected} was not refused for the plan: {refused_for_plan:?}"
        );
    }
}

/// Live path: the lockdown is durable in research mode only. The kernel-level
/// plan approval unlocks a real write, and editing the plan locks it again.
#[tokio::test]
async fn live_path_plan_approval_unlocks_and_plan_change_revokes() {
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel
        .create_agent_full(agent_cfg("worker", "standard"))
        .await
        .unwrap()
        .id;
    kernel.enter_research_mode(agent, "conv-1").unwrap();
    let write = |content: &'static str| {
        execute_kernel_tool(
            &kernel,
            agent,
            "write_file",
            serde_json::json!({"path": "note.txt", "content": content}),
        )
    };

    let error = write("one").await.unwrap_err().to_string();
    assert!(error.contains("plan has not been approved"), "{error}");

    kernel.record_plan(agent, "conv-1", 1, "sha256:aa").unwrap();
    kernel
        .approve_plan(agent, "conv-1", 1, "sha256:aa")
        .unwrap();
    assert!(write("two").await.unwrap().success);

    kernel.record_plan(agent, "conv-1", 2, "sha256:bb").unwrap();
    let error = write("three").await.unwrap_err().to_string();
    assert!(error.contains("plan has not been approved"), "{error}");
    assert!(kernel
        .approve_plan(agent, "conv-1", 1, "sha256:aa")
        .is_err());

    kernel.leave_run_mode(agent).unwrap();
    assert!(write("four").await.unwrap().success);
}

/// Sub-agents never hold more than their parent, and a read-only sub-agent
/// cannot write even when its parent's plan is approved.
#[tokio::test]
async fn supervised_sub_agents_are_attenuated() {
    use kernel::supervisor::SubagentSpec;
    use kernel::AgentKernelImpl;

    let kernel = AgentKernelImpl::new().unwrap();
    let parent = kernel
        .create_agent_full(agent_cfg("parent", "standard"))
        .await
        .unwrap()
        .id;
    kernel.enter_research_mode(parent, "conv-1").unwrap();
    let spawn = |name: &'static str, read_only: bool, drop: Vec<String>| {
        kernel.spawn_supervised_agent(
            parent,
            SubagentSpec {
                name: name.into(),
                task: "step".into(),
                read_only,
                drop_capabilities: drop,
                private_workspace: false,
            },
        )
    };
    let capabilities = |agent| {
        kernel
            .syscall_gate
            .agent_info(agent)
            .unwrap()
            .capabilities
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    };
    let parent_caps = capabilities(parent);

    let reader = spawn("reader", true, Vec::new()).await.unwrap();
    let writer = spawn("writer", false, Vec::new()).await.unwrap();
    let narrowed = spawn("narrowed", false, vec!["CAP_EXEC".into()])
        .await
        .unwrap();
    for child in [reader, writer, narrowed] {
        assert!(capabilities(child).is_subset(&parent_caps));
        assert!(kernel.is_supervised(child));
        assert_eq!(kernel.run_mode(child).unwrap().conversation, "conv-1");
        assert_ne!(
            kernel.syscall_gate.agent_info(child).unwrap().cgroup,
            kernel.syscall_gate.agent_info(parent).unwrap().cgroup,
            "each sub-agent has its own cgroup"
        );
    }
    assert!(!capabilities(reader).contains("CAP_FILE_WRITE"));
    assert!(capabilities(writer).contains("CAP_FILE_WRITE"));
    assert!(!capabilities(narrowed).contains("CAP_EXEC"));

    let write = |agent| {
        execute_kernel_tool(
            &kernel,
            agent,
            "write_file",
            serde_json::json!({"path": "child.txt", "content": "x"}),
        )
    };
    // Before approval nobody writes.
    for child in [reader, writer] {
        let error = write(child).await.unwrap_err().to_string();
        assert!(error.contains("plan has not been approved"), "{error}");
    }
    kernel
        .record_plan(parent, "conv-1", 1, "sha256:aa")
        .unwrap();
    kernel
        .approve_plan(parent, "conv-1", 1, "sha256:aa")
        .unwrap();
    kernel.delegate_plan_step(parent, writer, "s1").unwrap();
    kernel.delegate_plan_step(parent, reader, "s1").unwrap();
    assert!(write(writer).await.unwrap().success);
    // The read-only child is past the lockdown now, and stopped by capability.
    let error = write(reader).await.unwrap_err().to_string();
    assert!(error.contains("missing capability"), "{error}");
}
