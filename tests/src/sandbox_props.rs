//! Property-based tests for Sandbox (Properties 10, 11, 27).
//!
//! Property 10: Sandbox boundary enforcement — actions outside boundary intercepted.
//! Property 11: New agents are sandboxed by default.
//! Property 27: Sandbox isolation between agents — one agent can't affect another's state.

use std::path::PathBuf;

use proptest::prelude::*;

use kernel::sandbox::*;
use kernel::{IsolationLevel, SandboxConfig};

fn arb_workspace() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just("agent1"), Just("workspace"), Just("nested-sandbox"),]
}

fn isolated_workspace(label: &str) -> PathBuf {
    std::env::temp_dir()
        .join(format!("starlings-sandbox-prop-{}", uuid::Uuid::new_v4()))
        .join(label)
}

proptest! {
    /// Property 10: For any sandboxed agent, actions targeting resources outside
    /// the sandbox boundary SHALL be intercepted.
    #[test]
    fn prop10_sandbox_boundary_enforcement(label in arb_workspace()) {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let workspace = isolated_workspace(label);
        let config = SandboxConfig {
            workspace_dir: workspace.clone(),
            allowed_network_hosts: Some(vec!["allowed.com".to_string()]),
            max_disk_usage_bytes: None,
            max_memory_bytes: None,
            isolation_level: IsolationLevel::Filesystem,
            container_image: None,
        };
        let sid = mgr.create_sandbox(agent_id, &config).unwrap();

        // File access within boundary should succeed
        let inside = workspace.join("subdir/file.txt");
        prop_assert!(mgr.intercept_action(sid, &SandboxAction::FileAccess(inside)).is_ok());

        // File access outside boundary should be blocked
        let outside_paths = vec![
            PathBuf::from("/etc/passwd"),
            PathBuf::from("/root/.ssh/id_rsa"),
            workspace.join("../../etc/shadow"),
        ];
        for path in outside_paths {
            let result = mgr.intercept_action(sid, &SandboxAction::FileAccess(path.clone()));
            prop_assert!(result.is_err(), "Path {:?} should be blocked", path);
        }

        // Network access to disallowed host should be blocked
        let result = mgr.intercept_action(sid, &SandboxAction::NetworkAccess("https://evil.com".to_string()));
        prop_assert!(result.is_err());

        // Network access to allowed host should pass
        let result = mgr.intercept_action(sid, &SandboxAction::NetworkAccess("https://allowed.com".to_string()));
        prop_assert!(result.is_ok());

        std::fs::remove_dir_all(workspace.parent().unwrap()).ok();
    }

    /// Property 11: For any new agent without explicit broader permissions,
    /// SHALL be assigned to a sandbox. We verify that create_sandbox always
    /// succeeds and the agent is tracked.
    #[test]
    fn prop11_new_agents_sandboxed_by_default(label in arb_workspace()) {
        let mgr = SandboxManagerImpl::new();
        let agent_id = uuid::Uuid::new_v4();
        let workspace = isolated_workspace(label);
        let config = SandboxConfig {
            workspace_dir: workspace.clone(),
            allowed_network_hosts: None,
            max_disk_usage_bytes: None,
            max_memory_bytes: None,
            isolation_level: IsolationLevel::Filesystem,
            container_image: None,
        };

        // Creating a sandbox for a new agent should always succeed
        let sid = mgr.create_sandbox(agent_id, &config);
        prop_assert!(sid.is_ok(), "Sandbox creation should succeed for any new agent");

        // Agent should be tracked
        let found = mgr.get_sandbox_for_agent(agent_id);
        prop_assert!(found.is_some(), "Agent should have a sandbox assigned");
        prop_assert_eq!(found.unwrap(), sid.unwrap());
        std::fs::remove_dir_all(workspace.parent().unwrap()).ok();
    }

    /// Property 27: For any two agents in separate sandboxes, one's actions
    /// SHALL not modify the other's visible state.
    #[test]
    fn prop27_sandbox_isolation_between_agents(
        label in Just("isolated"),
    ) {
        let mgr = SandboxManagerImpl::new();
        let agent1 = uuid::Uuid::new_v4();
        let agent2 = uuid::Uuid::new_v4();
        let root = isolated_workspace(label);
        let ws1 = root.join("agent1");
        let ws2 = root.join("agent2");

        let config1 = SandboxConfig {
            workspace_dir: ws1.clone(),
            allowed_network_hosts: Some(vec!["api1.com".to_string()]),
            max_disk_usage_bytes: None,
            max_memory_bytes: None,
            isolation_level: IsolationLevel::Filesystem,
            container_image: None,
        };
        let config2 = SandboxConfig {
            workspace_dir: ws2.clone(),
            allowed_network_hosts: Some(vec!["api2.com".to_string()]),
            max_disk_usage_bytes: None,
            max_memory_bytes: None,
            isolation_level: IsolationLevel::Filesystem,
            container_image: None,
        };

        let sid1 = mgr.create_sandbox(agent1, &config1).unwrap();
        let sid2 = mgr.create_sandbox(agent2, &config2).unwrap();

        // Agent1 cannot access agent2's workspace
        let cross_access = mgr.intercept_action(sid1, &SandboxAction::FileAccess(ws2.join("secret.txt")));
        prop_assert!(cross_access.is_err(), "Agent1 should not access agent2's workspace");

        // Agent2 cannot access agent1's workspace
        let cross_access = mgr.intercept_action(sid2, &SandboxAction::FileAccess(ws1.join("data.txt")));
        prop_assert!(cross_access.is_err(), "Agent2 should not access agent1's workspace");

        // Agent1 cannot use agent2's allowed network hosts
        let net_cross = mgr.intercept_action(sid1, &SandboxAction::NetworkAccess("https://api2.com".to_string()));
        prop_assert!(net_cross.is_err(), "Agent1 should not access agent2's network hosts");

        // Each agent can access their own workspace
        prop_assert!(mgr.intercept_action(sid1, &SandboxAction::FileAccess(ws1.join("my_file.txt"))).is_ok());
        prop_assert!(mgr.intercept_action(sid2, &SandboxAction::FileAccess(ws2.join("my_file.txt"))).is_ok());
        std::fs::remove_dir_all(root.parent().unwrap()).ok();
    }
}

// ─── Process sandbox: egress policy and escalation (issue #471) ─────────────

use kernel::netfilter::{EgressDenial, EgressPolicy};
use kernel::process_sandbox::{
    EscalationRequest, EscalationVerdict, EscalationWant, ProcessSandboxSettings,
};

fn arb_host() -> impl Strategy<Value = String> {
    "[a-z]{1,8}(\\.[a-z]{1,8}){1,3}"
}

fn arb_non_public_ip() -> impl Strategy<Value = std::net::IpAddr> {
    prop_oneof![
        (any::<u8>(), any::<u8>(), any::<u8>())
            .prop_map(|(a, b, c)| std::net::Ipv4Addr::new(10, a, b, c).into()),
        (16u8..32, any::<u8>(), any::<u8>())
            .prop_map(|(a, b, c)| std::net::Ipv4Addr::new(172, a, b, c).into()),
        (any::<u8>(), any::<u8>())
            .prop_map(|(a, b)| std::net::Ipv4Addr::new(192, 168, a, b).into()),
        (any::<u8>(), any::<u8>(), any::<u8>())
            .prop_map(|(a, b, c)| std::net::Ipv4Addr::new(127, a, b, c).into()),
        (any::<u8>(), any::<u8>())
            .prop_map(|(a, b)| std::net::Ipv4Addr::new(169, 254, a, b).into()),
        Just(std::net::Ipv6Addr::LOCALHOST.into()),
        any::<u16>().prop_map(|a| std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, a).into()),
        any::<u16>().prop_map(|a| std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, a).into()),
    ]
}

proptest! {
    /// A host on the deny list is refused whatever the allow list says,
    /// directly or through a wildcard, and regardless of case or a trailing dot.
    #[test]
    fn prop_egress_deny_wins_over_allow(
        host in arb_host(),
        wildcard_allow in any::<bool>(),
        wildcard_deny in any::<bool>(),
        port in prop_oneof![Just(80u16), Just(443u16)],
    ) {
        let parent = host.split_once('.').unwrap().1.to_string();
        let allow = if wildcard_allow { format!("*.{parent}") } else { host.clone() };
        let deny = if wildcard_deny { format!("*.{parent}") } else { host.to_uppercase() };
        let allowed_only = EgressPolicy::new([allow.clone()], [], []);
        prop_assert_eq!(allowed_only.check_target(&host, port), Ok(host.clone()));
        let policy = EgressPolicy::new([allow], [deny], []);
        prop_assert_eq!(policy.check_target(&host, port), Err(EgressDenial::DeniedHost));
        prop_assert_eq!(
            policy.check_target(&format!("{}.", host.to_uppercase()), port),
            Err(EgressDenial::DeniedHost)
        );
    }

    /// Only an allow-listed name on an allowed port passes; anything else,
    /// including every IP literal that was not named, is refused.
    #[test]
    fn prop_egress_default_deny(
        allowed in arb_host(),
        other in arb_host(),
        port in any::<u16>(),
        literal in any::<[u8; 4]>(),
    ) {
        let policy = EgressPolicy::new([allowed.clone()], [], []);
        let verdict = policy.check_target(&allowed, port);
        prop_assert_eq!(verdict.is_ok(), port == 80 || port == 443);
        if other != allowed {
            prop_assert!(policy.check_target(&other, 443).is_err());
        }
        let literal = std::net::Ipv4Addr::from(literal).to_string();
        prop_assert_eq!(policy.check_target(&literal, 443), Err(EgressDenial::IpLiteral));
        prop_assert!(EgressPolicy::new([], [], []).is_empty());
    }

    /// DNS-rebinding guard: an allow-listed name whose answer contains any
    /// non-public address is refused, wherever that address sits in the answer.
    #[test]
    fn prop_egress_non_public_resolution_is_blocked(
        host in arb_host(),
        private in arb_non_public_ip(),
        private_first in any::<bool>(),
    ) {
        let policy = EgressPolicy::new([host.clone()], [], []);
        let public = std::net::SocketAddr::from(([93, 184, 216, 34], 443));
        let private = std::net::SocketAddr::new(private, 443);
        let answer = if private_first { vec![private, public] } else { vec![public, private] };
        prop_assert_eq!(
            policy.check_resolved(&host, &answer),
            Err(EgressDenial::NonPublicAddress)
        );
        prop_assert_eq!(policy.check_resolved(&host, &[private]), Err(EgressDenial::NonPublicAddress));
        prop_assert!(policy.check_resolved(&host, &[public]).is_ok());
    }

    /// Escalation never widens silently: with no escalation policy, a request
    /// is at best approval-required, and a denied host is never approvable.
    #[test]
    fn prop_escalation_is_never_allowed_without_policy(
        host in arb_host(),
        denied in any::<bool>(),
        justification in "[a-z ]{0,40}",
    ) {
        let settings = ProcessSandboxSettings {
            denied_network_hosts: if denied { vec![host.clone()] } else { Vec::new() },
            ..Default::default()
        };
        let verdict = settings.evaluate_escalation(&EscalationRequest {
            justification: justification.clone(),
            wants: vec![EscalationWant::NetworkHost(host)],
        });
        prop_assert_ne!(&verdict, &EscalationVerdict::Allowed);
        if denied || justification.trim().is_empty() {
            prop_assert!(matches!(verdict, EscalationVerdict::Denied(_)));
        } else {
            prop_assert_eq!(verdict, EscalationVerdict::ApprovalRequired);
        }
    }
}

/// Property 11 extension: selecting process isolation is an explicit operator
/// choice; the default stays filesystem-only with no network.
#[test]
fn process_isolation_is_opt_in_for_default_agents() {
    let mgr = SandboxManagerImpl::new();
    let default = mgr.default_agent_config();
    assert_eq!(default.isolation_level, IsolationLevel::Filesystem);
    assert_eq!(default.allowed_network_hosts, Some(Vec::new()));

    mgr.configure_process_sandbox(ProcessSandboxSettings {
        isolation: kernel::process_sandbox::DefaultIsolation::Process,
        allowed_network_hosts: vec!["crates.io".into()],
        ..Default::default()
    });
    let selected = mgr.default_agent_config();
    assert_eq!(
        selected.isolation_level,
        if cfg!(target_os = "linux") {
            IsolationLevel::Process
        } else {
            IsolationLevel::Filesystem
        }
    );
    assert_eq!(
        selected.allowed_network_hosts,
        Some(vec!["crates.io".into()])
    );
    // The workspace is still a fresh kernel-owned one under the managed root.
    assert_eq!(
        selected.workspace_dir.parent(),
        Some(SandboxManagerImpl::managed_root().as_path())
    );
}
