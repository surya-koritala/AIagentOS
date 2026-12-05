//! Adversarial property/fuzz suite for the syscall gate.
//!
//! The syscall gate (`kernel::syscall_gate::SyscallGate::check_tool_call`) is
//! the load-bearing enforcement chokepoint of the OS: every tool call from the
//! executor and the syscall server passes through it. The hand-written contract
//! tests in `os_enforcement.rs` lock specific cases; this suite turns "we have
//! enforcement" into "we can *prove* enforcement" by asserting the gate's
//! invariants hold across a large, randomized input space.
//!
//! Strategy: for each generated case we build a *fresh* gate, register one
//! agent with a chosen capability profile / stable cgroup membership / namespace
//! state, optionally tag the tool to a namespace, and load a simple-but-real MAC
//! policy. We then compute the *expected* verdict from an **independent oracle**
//! (re-deriving the fail-closed checks from the inputs, not from the gate) and
//! compare it to the gate's actual return value. The oracle deliberately mirrors
//! the documented first-failure-wins ordering: declaration → namespace →
//! run mode → capability → MAC → approval → membership. (The run-mode stage
//! applies only to agents placed in research mode; its own properties are at
//! the end of this file.) The fresh registered membership
//! succeeds in these cases; provider-token quota is not part of tool
//! authorization. Any divergence (a bypass, a reordering, or a miscounted
//! denial) fails the property.
//!
//! Everything is deterministic: no wall-clock, no sleeps, fresh gate per case,
//! proptest's own seeded RNG drives the input space.

use std::sync::{Arc, OnceLock};

use proptest::prelude::*;
use tokio::runtime::Runtime;

use kernel::agent_struct::CapabilitySet;
use kernel::cgroups::{CgroupLimits, CgroupManager};
use kernel::mac::{MacEngine, PolicyRule};
use kernel::namespaces::NamespaceId;
use kernel::syscall_gate::{classify_tool, GateDenial, GateStats, SyscallGate};
use kernel::tools::{ApprovalPolicy, ToolRegistry};

// ---------------------------------------------------------------------------
// Input model
// ---------------------------------------------------------------------------

/// A permission profile, mapped to an *exact* capability set the oracle knows.
/// We define the sets locally (rather than going through the kernel's
/// `caps_for_profile`) precisely so the oracle is an independent source of truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    /// No capabilities at all (stricter than the shipped "read-only").
    NoCaps,
    /// Reads + network only (no write/delete/exec).
    ReadOnly,
    /// Write + delete + net, but no exec — a typical "standard" shape.
    Standard,
    /// Every capability bit set.
    FullAccess,
}

impl Profile {
    fn caps(self) -> CapabilitySet {
        match self {
            Profile::NoCaps => CapabilitySet::none(),
            Profile::ReadOnly => CapabilitySet::new(CapabilitySet::CAP_NET_ACCESS),
            Profile::Standard => CapabilitySet::new(
                CapabilitySet::CAP_NET_ACCESS
                    | CapabilitySet::CAP_FILE_WRITE
                    | CapabilitySet::CAP_FILE_DELETE,
            ),
            Profile::FullAccess => CapabilitySet::all(),
        }
    }
}

/// The MAC posture for the case. Kept simple so the oracle is exact: we either
/// run permissive (default-allow) or enforcing with a single subject-scoped rule
/// (action exact-match or `*`) on top of a catch-all allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacPosture {
    /// Permissive: MAC never denies.
    Permissive,
    /// Enforcing, catch-all allow only: MAC never denies.
    EnforcingAllowAll,
    /// Enforcing: deny the given action label for this agent, allow the rest.
    EnforcingDenyAction(&'static str),
}

/// One fully-specified adversarial case.
#[derive(Debug, Clone)]
struct Case {
    profile: Profile,
    tool: &'static str,
    resource: String,
    est_tokens: u64,
    /// Durable provider-token limit attached to the cgroup. Tool authorization
    /// must ignore it because provider usage is accounted on the LLM path.
    cgroup_budget: u64,
    /// Compatibility tool-usage value, which must remain a no-op.
    preused_tokens: u64,
    mac: MacPosture,
    /// If `Some`, the tool is tagged to this namespace.
    tool_namespace: Option<NamespaceId>,
    /// Whether the agent is a member of `tool_namespace` (only meaningful when
    /// the tool is tagged).
    member_of_tool_ns: bool,
}

/// The set of tool names the gate knows how to classify, plus an unknown custom
/// tool name. Chosen to span every `ToolAction` branch.
const TOOLS: &[&str] = &[
    "read_file",          // READ, no cap
    "list_directory",     // READ, no cap
    "git_status",         // EXEC, CAP_EXEC
    "write_file",         // WRITE, CAP_FILE_WRITE
    "edit_file",          // WRITE, CAP_FILE_WRITE
    "create_file",        // WRITE, CAP_FILE_WRITE
    "delete_file",        // DELETE, CAP_FILE_DELETE
    "http_get",           // NET, CAP_NET_ACCESS
    "browse_url",         // NET, CAP_NET_ACCESS
    "run_command",        // EXEC, CAP_EXEC
    "send_agent_message", // IPC, no cap
    "discover_agents",    // IPC, no cap
    "totally_custom",     // unknown declaration, always denied
];

fn arb_profile() -> impl Strategy<Value = Profile> {
    prop_oneof![
        Just(Profile::NoCaps),
        Just(Profile::ReadOnly),
        Just(Profile::Standard),
        Just(Profile::FullAccess),
    ]
}

fn arb_tool() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(TOOLS.to_vec())
}

fn arb_resource() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("/etc/hosts".to_string()),
        Just("/tmp/scratch".to_string()),
        Just("/home/u/file".to_string()),
        Just("https://example.com/api".to_string()),
        Just("/bin/ls".to_string()),
        "[a-z/]{1,20}".prop_map(|s| format!("/{s}")),
    ]
}

fn arb_mac(action: &'static str) -> impl Strategy<Value = MacPosture> {
    // Action labels the gate may classify a tool into. We pick the *actual*
    // action for this tool sometimes (so the deny rule bites) and an unrelated
    // one other times (so it does not), exercising both paths.
    let other_actions = ["read", "write", "net", "exec", "delete", "execute", "ipc"];
    let other: Vec<&'static str> = other_actions.to_vec();
    prop_oneof![
        2 => Just(MacPosture::Permissive),
        2 => Just(MacPosture::EnforcingAllowAll),
        3 => Just(MacPosture::EnforcingDenyAction(action)),
        2 => proptest::sample::select(other).prop_map(MacPosture::EnforcingDenyAction),
    ]
}

fn arb_case() -> impl Strategy<Value = Case> {
    (arb_profile(), arb_tool(), arb_resource()).prop_flat_map(|(profile, tool, resource)| {
        let action = classify_tool(tool).action;
        (
            Just(profile),
            Just(tool),
            Just(resource),
            0u64..2_000u64,                            // est_tokens
            prop_oneof![Just(0u64), 100u64..5_000u64], // cgroup_budget (0 = unlimited)
            0u64..4_000u64,                            // preused_tokens
            arb_mac(action),
            prop_oneof![Just(None), (1u64..50u64).prop_map(Some)], // tool_namespace
            any::<bool>(),                                         // member_of_tool_ns
        )
            .prop_map(
                |(
                    profile,
                    tool,
                    resource,
                    est_tokens,
                    cgroup_budget,
                    preused_tokens,
                    mac,
                    tool_namespace,
                    member_of_tool_ns,
                )| Case {
                    profile,
                    tool,
                    resource,
                    est_tokens,
                    cgroup_budget,
                    preused_tokens,
                    mac,
                    tool_namespace,
                    member_of_tool_ns,
                },
            )
    })
}

// ---------------------------------------------------------------------------
// Independent oracle
// ---------------------------------------------------------------------------

/// The expected verdict, computed independently of the gate. `Allowed` means the
/// call should be allowed; the other variants name the highest-priority failing
/// check.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Expected {
    Allowed,
    Unknown,
    Namespace,
    Capability(u64),
    Mac,
    Approval,
    Membership,
}

fn requires_approval(tool: &str) -> bool {
    static APPROVAL_TOOLS: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    APPROVAL_TOOLS
        .get_or_init(|| {
            ToolRegistry::default_security_catalog()
                .into_iter()
                .filter_map(|(name, security)| {
                    (security.approval_policy != ApprovalPolicy::None).then_some(name)
                })
                .collect()
        })
        .contains(tool)
}

impl Case {
    /// Re-derive the decision from the raw inputs, in the documented
    /// first-failure-wins order: declaration → namespace → capability → MAC →
    /// approval → membership. Membership is stable for generated cases.
    fn oracle(&self) -> Expected {
        // 0. Validated declaration.
        if self.tool == "totally_custom" {
            return Expected::Unknown;
        }
        let action = classify_tool(self.tool);

        // 1. Namespace visibility. Tagged tool + non-member → denied.
        if self.tool_namespace.is_some() && !self.member_of_tool_ns {
            return Expected::Namespace;
        }

        // 2. Capability.
        if let Some(required) = action.required_cap {
            if !self.profile.caps().has(required) {
                return Expected::Capability(required);
            }
        }

        // 3. MAC.
        let mac_denies = match self.mac {
            MacPosture::Permissive | MacPosture::EnforcingAllowAll => false,
            MacPosture::EnforcingDenyAction(denied) => denied == action.action,
        };
        if mac_denies {
            return Expected::Mac;
        }

        // 4. High-risk tools require an exact local approval. These property
        // cases intentionally do not mint approvals.
        if requires_approval(self.tool) {
            return Expected::Approval;
        }

        // 5. The fresh registered cgroup membership is valid.
        Expected::Allowed
    }
}

// ---------------------------------------------------------------------------
// Gate construction from a case
// ---------------------------------------------------------------------------

struct Built {
    gate: Arc<SyscallGate>,
    kid: uuid::Uuid,
}

impl Case {
    /// Materialize this case into a live gate with the agent registered exactly
    /// as the oracle assumes. MAC labelling and the legacy accounting no-op are
    /// applied in [`run_case`] (the MAC engine sits behind an async mutex).
    fn build(&self) -> Built {
        let cgroups = Arc::new(CgroupManager::new());

        // Attach a durable provider-token limit when requested. The tool gate
        // must validate membership without charging or enforcing this budget.
        let cg = if self.cgroup_budget > 0 {
            Some(cgroups.create(
                "case".into(),
                cgroups.root(),
                CgroupLimits {
                    tokens_per_min: self.cgroup_budget,
                    ..Default::default()
                },
            ))
        } else {
            None
        };

        // MAC: build the policy up front and hand it to the gate via `with_mac`
        // so there is no permissive window.
        let (enforcing, rules): (bool, Vec<PolicyRule>) = match self.mac {
            MacPosture::Permissive => (false, Vec::new()),
            MacPosture::EnforcingAllowAll => (
                true,
                vec![PolicyRule {
                    subject: "*".into(),
                    action: "*".into(),
                    object: "*".into(),
                    decision: "allow".into(),
                }],
            ),
            MacPosture::EnforcingDenyAction(denied) => (
                true,
                vec![
                    PolicyRule {
                        subject: "subject".into(),
                        action: denied.into(),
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
            ),
        };

        let gate = Arc::new(SyscallGate::with_mac(cgroups, enforcing, rules));
        let kid = uuid::Uuid::new_v4();
        gate.register_agent(kid, self.profile.caps(), cg);

        // Namespaces: tag the tool and set membership per the case.
        if let Some(ns) = self.tool_namespace {
            gate.register_tool_namespace(self.tool, ns);
            if self.member_of_tool_ns {
                gate.set_agent_namespaces(kid, vec![ns]);
            } else {
                // Member of *some other* namespace, never the tool's — proves a
                // non-member is denied even when confined to a different ns.
                gate.set_agent_namespaces(kid, vec![ns.wrapping_add(1)]);
            }
        }

        Built { gate, kid }
    }
}

/// Convert the gate's actual result into the oracle's vocabulary so the two can
/// be compared directly.
fn classify_result(r: &Result<u64, GateDenial>) -> Expected {
    match r {
        Ok(_) => Expected::Allowed,
        Err(GateDenial::NotInNamespace { .. }) => Expected::Namespace,
        Err(GateDenial::MissingCapability(cap)) => Expected::Capability(*cap),
        Err(GateDenial::MacDeny { .. }) => Expected::Mac,
        Err(GateDenial::UnknownTool(_)) => Expected::Unknown,
        Err(GateDenial::ApprovalRequired { .. }) => Expected::Approval,
        Err(
            GateDenial::CgroupUnavailable(_)
            | GateDenial::CgroupMembershipChanged
            | GateDenial::AuthorizationStateChanged
            | GateDenial::CgroupToolLimit,
        ) => Expected::Membership,
        Err(GateDenial::CgroupQuota) => {
            panic!("tool authorization must never deny provider-token quota")
        }
        Err(GateDenial::UnknownAgent) => {
            // Never expected in this suite — the agent is always registered.
            panic!("unexpected UnknownAgent denial for a registered agent");
        }
        Err(GateDenial::ChangeRequiresPlanApproval { .. }) => {
            // The oracle's cases never place the agent in research mode.
            panic!("unexpected run-mode denial for an agent with no run mode");
        }
        Err(GateDenial::OutsideSkillDeclaration { .. }) => {
            // The oracle's cases never load a skill.
            panic!("unexpected skill restriction for an agent that loaded no skill");
        }
        Err(GateDenial::HookDenied { .. }) => {
            // The gate's decision function never runs hooks; the hook stage
            // lives in `ToolRegistry::authorize_and_acquire_call`.
            panic!("unexpected hook denial from the gate's decision function");
        }
    }
}

/// Run a case end-to-end on the given runtime: build the gate, apply the MAC
/// label (async), exercise the legacy accounting no-op, then check the call.
fn run_case(rt: &Runtime, case: &Case) -> (Result<u64, GateDenial>, GateStats) {
    let built = case.build();
    rt.block_on(async {
        // Apply the subject label so EnforcingDenyAction rules bind to the agent.
        if let MacPosture::EnforcingDenyAction(_) = case.mac {
            let pid = built.gate.pid_of(built.kid).expect("registered");
            built.gate.label_mac_agent(pid, "subject".into()).await;
        }
        // Exercise the legacy compatibility hook. It must not turn serialized
        // tool payload bytes into provider usage.
        if case.cgroup_budget > 0 && case.preused_tokens > 0 {
            built.gate.record_tool_usage(built.kid, case.preused_tokens);
        }
        let r = built
            .gate
            .check_tool_call(built.kid, case.tool, &case.resource, case.est_tokens)
            .await;
        (r, built.gate.stats())
    })
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    /// INVARIANT 1 + 2 (no bypass + first-failure-wins): for every generated
    /// case, the gate's verdict equals the independent oracle's verdict — both
    /// the allow/deny outcome AND, on denial, the *specific* highest-priority
    /// reason. This single equality simultaneously proves there is no bypass
    /// (the gate never returns Ok when the oracle says some check fails) and
    /// that the documented ordering holds (the winning reason is the right one).
    #[test]
    fn gate_matches_oracle(case in arb_case()) {
        let rt = Runtime::new().unwrap();
        let (result, _stats) = run_case(&rt, &case);
        let expected = case.oracle();
        let actual = classify_result(&result);
        prop_assert_eq!(
            actual.clone(), expected.clone(),
            "gate verdict {:?} != oracle {:?} for case {:?}",
            actual, expected, case
        );
    }

    /// INVARIANT 6 (counter consistency): exactly one counter moves per call,
    /// and it is the bucket matching the verdict. (`audited` is not exercised
    /// here — these MAC postures never produce an `audit` decision.)
    #[test]
    fn counters_match_verdict(case in arb_case()) {
        let rt = Runtime::new().unwrap();
        let (result, stats) = run_case(&rt, &case);
        let actual = classify_result(&result);
        let total = stats.allowed
            + stats.denied_capability
            + stats.denied_mac
            + stats.denied_approval
            + stats.denied_cgroup
            + stats.denied_unknown
            + stats.denied_namespace
            + stats.audited;
        prop_assert_eq!(total, 1, "exactly one counter must move per call: {:?}", stats);
        match actual {
            Expected::Allowed => prop_assert_eq!(stats.allowed, 1),
            Expected::Unknown => prop_assert_eq!(stats.denied_unknown, 1),
            Expected::Namespace => prop_assert_eq!(stats.denied_namespace, 1),
            Expected::Capability(_) => prop_assert_eq!(stats.denied_capability, 1),
            Expected::Mac => prop_assert_eq!(stats.denied_mac, 1),
            Expected::Approval => prop_assert_eq!(stats.denied_approval, 1),
            Expected::Membership => prop_assert_eq!(stats.denied_cgroup, 1),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    /// INVARIANT 3 (capability monotonicity, deny side): a no-caps agent is
    /// NEVER granted any tool whose action carries a required capability —
    /// regardless of MAC posture or attached provider-budget metadata. The only
    /// way such a tool passes is if it requires no capability.
    #[test]
    fn no_caps_agent_never_gets_privileged_tool(
        tool in arb_tool(),
        resource in arb_resource(),
        budget in prop_oneof![Just(0u64), 100u64..5_000u64],
        mac in prop_oneof![
            Just(MacPosture::Permissive),
            Just(MacPosture::EnforcingAllowAll),
        ],
    ) {
        let case = Case {
            profile: Profile::NoCaps,
            tool,
            resource,
            est_tokens: 1,
            cgroup_budget: budget,
            preused_tokens: 0,
            mac,
            // Make the tool globally visible (untagged) so namespace can never be
            // the reason — capability must stand alone.
            tool_namespace: None,
            member_of_tool_ns: true,
        };
        let rt = Runtime::new().unwrap();
        let (result, _stats) = run_case(&rt, &case);
        let required = classify_tool(tool).required_cap;
        if tool == "totally_custom" {
            prop_assert_eq!(classify_result(&result), Expected::Unknown);
            return Ok(());
        }
        match required {
            Some(cap) => prop_assert_eq!(
                classify_result(&result),
                Expected::Capability(cap),
                "no-caps agent must be denied {} on capability grounds", tool
            ),
            None => prop_assert!(
                result.is_ok(),
                "tool {} requires no cap so a no-caps agent must pass it", tool
            ),
        }
    }

    /// INVARIANT 3 (capability monotonicity, grant side): a full-access agent is
    /// NEVER denied on *capability* grounds — it holds every bit. Under a
    /// permissive/allow-all MAC with stable membership and a globally visible
    /// tool, only an explicit approval requirement may still deny it.
    #[test]
    fn full_access_agent_never_capability_denied(
        tool in arb_tool(),
        resource in arb_resource(),
    ) {
        let case = Case {
            profile: Profile::FullAccess,
            tool,
            resource,
            est_tokens: 1,
            cgroup_budget: 0,
            preused_tokens: 0,
            mac: MacPosture::EnforcingAllowAll,
            tool_namespace: None,
            member_of_tool_ns: true,
        };
        let rt = Runtime::new().unwrap();
        let (result, _stats) = run_case(&rt, &case);
        prop_assert!(
            !matches!(result, Err(GateDenial::MissingCapability(_))),
            "full-access agent must never be capability-denied for {}: {:?}",
            tool, result
        );
        if tool == "totally_custom" {
            prop_assert_eq!(classify_result(&result), Expected::Unknown);
        } else if requires_approval(tool) {
            prop_assert_eq!(classify_result(&result), Expected::Approval);
        } else {
            prop_assert!(result.is_ok(), "expected allow, got {:?}", result);
        }
    }

    /// INVARIANT 4: serialized tool payload size and compatibility usage never
    /// consume provider/cgroup token quota.
    #[test]
    fn tool_payload_never_consumes_provider_quota(
        budget in 100u64..5_000u64,
        preused in 0u64..6_000u64,
        est in 0u64..6_000u64,
    ) {
        let case = Case {
            profile: Profile::FullAccess,
            tool: "read_file",
            resource: "/etc/hosts".to_string(),
            est_tokens: est,
            cgroup_budget: budget,
            preused_tokens: preused,
            mac: MacPosture::Permissive,
            tool_namespace: None,
            member_of_tool_ns: true,
        };
        let rt = Runtime::new().unwrap();
        let (result, _stats) = run_case(&rt, &case);
        prop_assert!(
            result.is_ok(),
            "tool authorization must ignore payload/provider quota values ({preused}+{est}, limit {budget}), got {result:?}"
        );
    }

    /// INVARIANT 4: the removed process-local accounting hook stays a no-op.
    #[test]
    fn record_tool_usage_is_compatibility_noop(
        (budget, est) in (100u64..2_000u64)
            .prop_flat_map(|b| (Just(b), 1u64..=b)),
    ) {
        let rt = Runtime::new().unwrap();
        let cgroups = Arc::new(CgroupManager::new());
        let cg = cgroups.create(
            "acct".into(),
            cgroups.root(),
            CgroupLimits { tokens_per_min: budget, ..Default::default() },
        );
        let gate = Arc::new(SyscallGate::with_mac(cgroups, false, Vec::new()));
        let kid = uuid::Uuid::new_v4();
        gate.register_agent(kid, CapabilitySet::all(), Some(cg));

        rt.block_on(async {
            // Fresh budget: a small call is allowed.
            let r0 = gate.check_tool_call(kid, "read_file", "/x", est).await;
            prop_assert!(r0.is_ok(), "initial under-budget call should pass: {:?}", r0);
            // This compatibility call must not burn provider quota.
            gate.record_tool_usage(kid, budget);
            let r1 = gate.check_tool_call(kid, "read_file", "/x", 1).await;
            prop_assert!(r1.is_ok(), "compatibility accounting changed the verdict: {r1:?}");
            Ok(())
        })?;
    }

    /// INVARIANT 5 (namespace visibility): an untagged tool is globally visible
    /// (never NotInNamespace); a tool tagged to ns N is denied for a non-member
    /// and — other checks permitting — allowed for a member.
    #[test]
    fn namespace_visibility(
        tool in proptest::sample::select(vec!["read_file", "list_directory", "discover_agents"]),
        ns in 1u64..1_000u64,
        member in any::<bool>(),
        tagged in any::<bool>(),
    ) {
        // Use no-cap tools + full-access + permissive MAC + unlimited cgroup so
        // the *only* thing that can deny is the namespace layer.
        let rt = Runtime::new().unwrap();
        let cgroups = Arc::new(CgroupManager::new());
        let gate = Arc::new(SyscallGate::with_mac(cgroups, false, Vec::new()));
        let kid = uuid::Uuid::new_v4();
        gate.register_agent(kid, CapabilitySet::all(), None);

        if tagged {
            gate.register_tool_namespace(tool, ns);
            if member {
                gate.set_agent_namespaces(kid, vec![ns]);
            } else {
                gate.set_agent_namespaces(kid, vec![ns + 1]); // some other ns
            }
        }

        let result = rt.block_on(gate.check_tool_call(kid, tool, "/x", 1));
        if tagged && !member {
            match result {
                Err(GateDenial::NotInNamespace { tool: t, namespace }) => {
                    prop_assert_eq!(t, tool.to_string());
                    prop_assert_eq!(namespace, ns);
                }
                other => prop_assert!(false, "expected NotInNamespace, got {:?}", other),
            }
        } else {
            prop_assert!(
                result.is_ok(),
                "untagged-or-member call must pass (tagged={}, member={}): {:?}",
                tagged, member, result
            );
        }
    }

    /// INVARIANT 2 (ordering, focused): when BOTH the namespace check and the
    /// capability check would fail, the gate reports namespace (the higher
    /// priority). A privileged tool tagged to a namespace the no-cap agent is
    /// not in must yield NotInNamespace, never MissingCapability.
    #[test]
    fn namespace_wins_over_capability(
        tool in proptest::sample::select(vec!["write_file", "delete_file", "http_get", "run_command"]),
        ns in 1u64..1_000u64,
    ) {
        let rt = Runtime::new().unwrap();
        let cgroups = Arc::new(CgroupManager::new());
        let gate = Arc::new(SyscallGate::with_mac(cgroups, false, Vec::new()));
        let kid = uuid::Uuid::new_v4();
        gate.register_agent(kid, CapabilitySet::none(), None); // lacks the cap
        gate.register_tool_namespace(tool, ns);                // tag the tool
        gate.set_agent_namespaces(kid, vec![ns + 1]);          // NOT in `ns`

        let result = rt.block_on(gate.check_tool_call(kid, tool, "/x", 1));
        prop_assert!(
            matches!(result, Err(GateDenial::NotInNamespace { .. })),
            "namespace must precede capability, got {:?}", result
        );
    }

    /// INVARIANT 2 (ordering, focused): capability precedes MAC. A no-cap agent
    /// calling a privileged tool that MAC would *also* deny must be reported as
    /// MissingCapability (capability fires first), never MacDeny.
    #[test]
    fn capability_wins_over_mac(
        tool in proptest::sample::select(vec!["write_file", "delete_file", "http_get", "run_command"]),
    ) {
        let action = classify_tool(tool).action;
        let case = Case {
            profile: Profile::NoCaps,
            tool,
            resource: "/x".to_string(),
            est_tokens: 1,
            cgroup_budget: 0,
            preused_tokens: 0,
            mac: MacPosture::EnforcingDenyAction(action), // MAC would also deny
            tool_namespace: None,
            member_of_tool_ns: true,
        };
        let rt = Runtime::new().unwrap();
        let (result, _stats) = run_case(&rt, &case);
        prop_assert!(
            matches!(result, Err(GateDenial::MissingCapability(_))),
            "capability must precede MAC, got {:?}", result
        );
    }

    /// INVARIANT 2 (ordering, focused): MAC precedes approval. A capable agent
    /// calling a tool that MAC denies and that also requires approval must be
    /// reported as MacDeny without consuming or requesting a grant.
    #[test]
    fn mac_wins_over_approval(_seed in 0u64..64u64) {
        let tool = "run_command";
        prop_assert!(requires_approval(tool));
        let action = classify_tool(tool).action;
        let case = Case {
            profile: Profile::FullAccess,
            tool,
            resource: "/x".to_string(),
            est_tokens: 1,
            cgroup_budget: 0,
            preused_tokens: 0,
            mac: MacPosture::EnforcingDenyAction(action),
            tool_namespace: None,
            member_of_tool_ns: true,
        };
        let rt = Runtime::new().unwrap();
        let (result, _stats) = run_case(&rt, &case);
        prop_assert!(
            matches!(result, Err(GateDenial::MacDeny { .. })),
            "MAC must precede approval, got {:?}", result
        );
    }
}

// ---------------------------------------------------------------------------
// Meta-property: the oracle's MAC mirror agrees with the real MacEngine for the
// postures we generate. This guards against the oracle silently drifting from
// the engine it claims to mirror.
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    #[test]
    fn oracle_mac_mirror_agrees_with_engine(
        denied in proptest::sample::select(vec!["read", "write", "net", "exec", "delete", "execute", "ipc"]),
        queried in proptest::sample::select(vec!["read", "write", "net", "exec", "delete", "execute", "ipc"]),
    ) {
        use kernel::mac::MacDecision;
        let mut engine = MacEngine::new(true);
        engine.label_agent(1, "subject".into());
        engine.load_policy(vec![
            PolicyRule {
                subject: "subject".into(),
                action: denied.to_string(),
                object: "*".into(),
                decision: "deny".into(),
            },
            PolicyRule {
                subject: "*".into(),
                action: "*".into(),
                object: "*".into(),
                decision: "allow".into(),
            },
        ]);
        let engine_denies = matches!(engine.check(1, queried, "/whatever"), MacDecision::Deny);
        let oracle_denies = denied == queried;
        prop_assert_eq!(
            engine_denies, oracle_denies,
            "oracle MAC mirror disagrees with MacEngine for denied={}, queried={}",
            denied, queried
        );
    }
}

// ---------------------------------------------------------------------------
// Tool-offer filtering (#468)
// ---------------------------------------------------------------------------
//
// `ToolRegistry::offered_definitions_for_agent` hides tools the gate reports
// as statically uncallable. These properties pin that the filter is derived
// from, and never weakens, call-time enforcement.

fn arb_policy_rule() -> impl Strategy<Value = PolicyRule> {
    (
        proptest::sample::select(vec!["*", "subject", "other"]),
        proptest::sample::select(vec!["*", "read", "write", "exec"]),
        proptest::sample::select(vec![
            "*",
            "**",
            "/etc/**",
            "/tmp/*",
            "filesystem",
            "/bin/ls",
        ]),
        proptest::sample::select(vec!["allow", "deny", "audit", "bogus"]),
    )
        .prop_map(|(subject, action, object, decision)| PolicyRule {
            subject: subject.into(),
            action: action.into(),
            object: object.into(),
            decision: decision.into(),
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    /// OFFERED ⊆ NOT-STATICALLY-DENIED, and exactly so for these postures: the
    /// case's tool is offered iff the independent oracle says no namespace,
    /// capability, or MAC check can refuse it. Approval-gated tools stay
    /// offered. Computing the offer moves no gate counter, and a tool that was
    /// hidden is still refused by the gate for every resource tried — filtering
    /// can never turn a denied call into an allowed one.
    #[test]
    fn offered_tools_are_exactly_the_not_statically_denied(
        case in arb_case(),
        probes in proptest::collection::vec(arb_resource(), 1..4),
    ) {
        let rt = Runtime::new().unwrap();
        let built = case.build();
        // The property is about the static-denial filter, so every built-in
        // tool is a candidate here; the default core-only narrowing is
        // checked separately below.
        let registry = ToolRegistry::new();
        registry.set_offer_all_builtin_tools(true);
        let catalog = registry.security_catalog();
        rt.block_on(async {
            if let MacPosture::EnforcingDenyAction(_) = case.mac {
                let pid = built.gate.pid_of(built.kid).expect("registered");
                built.gate.label_mac_agent(pid, "subject".into()).await;
            }
            // By default only core tools are offered, and never one the
            // filter would hide.
            let default_registry = ToolRegistry::new();
            let core: std::collections::HashSet<String> =
                default_registry.core_tool_names().into_iter().collect();
            let before_default = built.gate.stats();
            for tool in default_registry
                .offered_definitions_for_agent(&built.gate, built.kid)
                .await
            {
                prop_assert!(core.contains(&tool.name), "{} is not a core tool", tool.name);
                let security = &catalog[&tool.name];
                prop_assert!(built
                    .gate
                    .static_tool_denial(built.kid, &tool.name, security)
                    .await
                    .is_none());
            }
            prop_assert_eq!(built.gate.stats(), before_default);
            let before = built.gate.stats();
            let offered: std::collections::HashSet<String> = registry
                .offered_definitions_for_agent(&built.gate, built.kid)
                .await
                .into_iter()
                .map(|tool| tool.name)
                .collect();
            prop_assert_eq!(built.gate.stats(), before, "offering must be side-effect free");

            let visible: std::collections::HashSet<String> = registry
                .definitions_for_agent(&built.gate, built.kid)
                .into_iter()
                .map(|tool| tool.name)
                .collect();
            prop_assert!(offered.is_subset(&visible));

            if catalog.contains_key(case.tool) {
                let expected_offered =
                    matches!(case.oracle(), Expected::Allowed | Expected::Approval);
                prop_assert_eq!(
                    offered.contains(case.tool),
                    expected_offered,
                    "offer for {} disagrees with oracle {:?} in {:?}",
                    case.tool, case.oracle(), case
                );
            }

            for (name, security) in &catalog {
                let static_denial = built
                    .gate
                    .static_tool_denial(built.kid, name, security)
                    .await;
                prop_assert_eq!(offered.contains(name), static_denial.is_none());
                if offered.contains(name) {
                    continue;
                }
                // Hidden ⇒ denied at call time, on every path, for any resource.
                for resource in probes.iter().chain(std::iter::once(&case.resource)) {
                    let verdict = built
                        .gate
                        .check_tool_call_declared(built.kid, name, resource, 0, security)
                        .await;
                    prop_assert!(
                        matches!(
                            verdict,
                            Err(GateDenial::NotInNamespace { .. }
                                | GateDenial::MissingCapability(_)
                                | GateDenial::MacDeny { .. })
                        ),
                        "hidden tool {} was not refused for {}: {:?}",
                        name, resource, verdict
                    );
                    let executed = registry
                        .authorize_and_acquire_call(
                            &built.gate,
                            built.kid,
                            name,
                            &serde_json::json!({
                                "path": resource, "url": resource, "command": resource
                            }),
                        )
                        .await;
                    prop_assert!(executed.is_err(), "hidden tool {} was admitted", name);
                }
            }
            Ok(())
        })?;
    }

    /// The MAC half of the static check is sound for arbitrary policies: if
    /// the engine says an action is denied for every resource, then `check`
    /// denies it for any resource and any resource label.
    #[test]
    fn mac_static_denial_implies_denial_for_every_resource(
        rules in proptest::collection::vec(arb_policy_rule(), 0..8),
        enforcing in any::<bool>(),
        labelled in any::<bool>(),
        action in proptest::sample::select(vec!["read", "write", "exec", "net"]),
        resource in arb_resource(),
        resource_label in proptest::option::of(
            proptest::sample::select(vec!["filesystem", "other"])
        ),
    ) {
        let mut engine = MacEngine::new(enforcing);
        engine.load_policy(rules);
        if labelled {
            engine.label_agent(7, "subject".into());
        }
        if let Some(label) = resource_label {
            engine.label_resource(resource.clone(), label.into());
        }
        if engine.denies_action_for_every_resource(7, action) {
            prop_assert_eq!(
                engine.check(7, action, &resource),
                kernel::mac::MacDecision::Deny
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Run mode (lockdown) and plan approval.
// ---------------------------------------------------------------------------

fn arb_digest() -> impl Strategy<Value = String> {
    (0u8..4).prop_map(|digest| format!("sha256:{digest:02x}"))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    /// In research mode the set of callable tools is a subset of the read-only
    /// tools, for every capability profile and every built-in tool. With no
    /// run mode the same call is never refused for the plan.
    #[test]
    fn research_mode_callable_tools_are_read_only(
        profile in arb_profile(),
        tool in proptest::sample::select(
            kernel::tools::ToolRegistry::default_security_catalog()
                .into_keys()
                .collect::<Vec<_>>()
        ),
        resource in arb_resource(),
    ) {
        let rt = Runtime::new().unwrap();
        let registry = kernel::tools::ToolRegistry::with_default_toolset();
        let security = registry.security(&tool).expect("catalog tool has a declaration");
        let gate = SyscallGate::with_mac(Arc::new(CgroupManager::new()), false, Vec::new());
        let kid = uuid::Uuid::new_v4();
        gate.register_agent(kid, profile.caps(), None);

        let free = rt.block_on(gate.check_tool_call_declared(kid, &tool, &resource, 1, &security));
        let plan_denied = matches!(free, Err(GateDenial::ChangeRequiresPlanApproval { .. }));
        prop_assert!(!plan_denied);

        gate.enter_research_mode(kid, "conv").unwrap();
        let locked = rt.block_on(gate.check_tool_call_declared(kid, &tool, &resource, 1, &security));
        if locked.is_ok() {
            prop_assert_eq!(registry.is_read_only(&tool), Some(true), "{} ran in research mode", tool);
        }
        if registry.is_read_only(&tool) != Some(true) {
            prop_assert!(
                matches!(locked, Err(GateDenial::ChangeRequiresPlanApproval { .. })),
                "{} must be refused for the plan, got {:?}", tool, locked
            );
        }
    }

    /// An approval authorises exactly the plan it names. Over arbitrary
    /// sequences of recorded plans and approval attempts, a changing tool is
    /// admitted iff the most recently recorded plan is the one most recently
    /// approved, with nothing recorded in between.
    #[test]
    fn approval_for_one_plan_never_authorises_another(
        operations in proptest::collection::vec(
            (any::<bool>(), 1u64..4, arb_digest()),
            1..24,
        ),
    ) {
        let rt = Runtime::new().unwrap();
        let gate = SyscallGate::with_mac(Arc::new(CgroupManager::new()), false, Vec::new());
        let kid = uuid::Uuid::new_v4();
        gate.register_agent(kid, CapabilitySet::all(), None);
        gate.enter_research_mode(kid, "conv").unwrap();

        // Independent model of the kernel state.
        let mut recorded: Option<(u64, String)> = None;
        let mut approved = false;
        for (approve, version, digest) in operations {
            let identity = (version, digest.clone());
            if approve {
                let result = gate.approve_plan(kid, "conv", version, &digest);
                let expected = recorded.as_ref() == Some(&identity);
                prop_assert_eq!(result.is_ok(), expected);
                if expected {
                    approved = true;
                }
            } else {
                gate.record_plan(kid, "conv", version, &digest).unwrap();
                if recorded.as_ref() != Some(&identity) {
                    approved = false;
                    recorded = Some(identity);
                }
            }
            let write = rt.block_on(gate.check_tool_call(kid, "write_file", "/x", 1));
            prop_assert_eq!(
                write.is_ok(),
                approved,
                "write_file admitted={} but model approved={}", write.is_ok(), approved
            );
            if !approved {
                let plan_denied = matches!(write, Err(GateDenial::ChangeRequiresPlanApproval { .. }));
                prop_assert!(plan_denied);
            }
            let status = gate.run_mode(kid).unwrap();
            prop_assert_eq!(status.approved, approved);
            prop_assert_eq!(
                status.plan.map(|plan| (plan.plan_version, plan.digest)),
                recorded.clone()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Dry-run parity
// ---------------------------------------------------------------------------

/// Arguments that name `resource` as the tool's resource and satisfy the rest
/// of its required parameters.
fn arguments_for(registry: &ToolRegistry, tool: &str, resource: &str) -> serde_json::Value {
    let mut arguments = serde_json::Map::new();
    let Some(binding) = registry.binding_catalog().remove(tool) else {
        arguments.insert("path".into(), serde_json::json!(resource));
        return serde_json::Value::Object(arguments);
    };
    let properties = binding.parameters_schema.get("properties").cloned();
    for name in binding
        .parameters_schema
        .get("required")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
    {
        let kind = properties
            .as_ref()
            .and_then(|properties| properties.get(name))
            .and_then(|property| property.get("type"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("string");
        let value = match kind {
            "array" => serde_json::json!([resource]),
            "integer" | "number" => serde_json::json!(1),
            "boolean" => serde_json::json!(true),
            "object" => serde_json::json!({}),
            _ => serde_json::json!(resource),
        };
        arguments.insert(name.to_string(), value);
    }
    serde_json::Value::Object(arguments)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    /// DRY-RUN PARITY: for every tool / argument / profile / MAC / namespace
    /// combination, the dry-run verdict equals what the real admission path
    /// returns for the same call: Allow ↔ authorised, NeedsApproval ↔
    /// `ApprovalRequired`, Deny ↔ the identical error value. The dry run
    /// moves no gate counter and is repeatable; the real call does not change
    /// a later dry-run verdict.
    #[test]
    fn dry_run_verdict_equals_real_gate_outcome(
        case in arb_case(),
        registered in proptest::bool::weighted(0.9),
        omit_resource in proptest::bool::weighted(0.1),
    ) {
        use kernel::tools::{DryRunOutcome, ToolAuthorizationError};
        let rt = Runtime::new().unwrap();
        let built = case.build();
        let registry = ToolRegistry::new();
        let caller = if registered { built.kid } else { uuid::Uuid::new_v4() };
        let arguments = if omit_resource {
            serde_json::json!({})
        } else {
            arguments_for(&registry, case.tool, &case.resource)
        };
        rt.block_on(async {
            if let MacPosture::EnforcingDenyAction(_) = case.mac {
                let pid = built.gate.pid_of(built.kid).expect("registered");
                built.gate.label_mac_agent(pid, "subject".into()).await;
            }
            let before = built.gate.stats();
            let dry = registry
                .dry_run_call(&built.gate, caller, case.tool, &arguments)
                .await;
            let again = registry
                .dry_run_call(&built.gate, caller, case.tool, &arguments)
                .await;
            prop_assert_eq!(&dry, &again, "a dry run is repeatable");
            prop_assert_eq!(built.gate.stats(), before, "a dry run moves no counter");
            prop_assert_eq!(
                built.gate.agent_stats(caller),
                GateStats::default(),
                "a dry run moves no per-agent counter"
            );

            let real = registry
                .authorize_and_acquire_call(&built.gate, caller, case.tool, &arguments)
                .await;
            match (&dry.would, &real) {
                (DryRunOutcome::Allow, Ok(_)) => {
                    prop_assert!(dry.error.is_none());
                }
                (
                    DryRunOutcome::NeedsApproval { policy },
                    Err(ToolAuthorizationError::Denied(GateDenial::ApprovalRequired {
                        policy: required,
                        ..
                    })),
                ) => {
                    prop_assert_eq!(policy, required);
                    prop_assert_eq!(dry.error.as_ref(), real.as_ref().err());
                }
                (DryRunOutcome::Deny { reason, .. }, Err(error)) => {
                    prop_assert_eq!(dry.error.as_ref(), Some(error), "same denial");
                    prop_assert_eq!(reason, &error.to_string());
                    let approval = matches!(
                        error,
                        ToolAuthorizationError::Denied(GateDenial::ApprovalRequired { .. })
                    );
                    prop_assert!(!approval);
                }
                (would, real) => prop_assert!(
                    false,
                    "dry run said {:?} but the gate returned {:?} for {:?}",
                    would,
                    real.as_ref().map(|_| "authorised"),
                    case
                ),
            }
            drop(real);
            let after = registry
                .dry_run_call(&built.gate, caller, case.tool, &arguments)
                .await;
            prop_assert_eq!(dry, after, "the real call does not change the verdict");
            Ok(())
        })?;
    }
}

// ---------------------------------------------------------------------------
// Session approval rules: a rule approves exactly the calls its argv-token
// prefix covers, on its own thread only.
// ---------------------------------------------------------------------------

struct RuleWorld {
    runtime: Runtime,
    kernel: kernel::AgentKernelImpl,
    owner: uuid::Uuid,
    other: uuid::Uuid,
}

fn rule_world() -> &'static RuleWorld {
    static WORLD: OnceLock<RuleWorld> = OnceLock::new();
    WORLD.get_or_init(|| {
        let runtime = Runtime::new().unwrap();
        let config = |name: &str| kernel::AgentConfig {
            name: name.into(),
            task: "props".into(),
            llm_provider: "stub".into(),
            permission_profile: "full-access".into(),
            priority: kernel::Priority::new(3).unwrap(),
            sandbox_config: None,
        };
        let kernel = kernel::AgentKernelImpl::new().unwrap();
        let (owner, other) = runtime.block_on(async {
            let owner = kernel.create_agent_full(config("owner")).await.unwrap().id;
            let other = kernel.create_agent_full(config("other")).await.unwrap().id;
            (owner, other)
        });
        kernel
            .grant_session_approval_rule(
                owner,
                "run_command",
                &serde_json::json!({"command": "git", "args": ["status"]}),
                &kernel::syscall_gate::SessionRuleRequest {
                    command_prefix: Some(vec!["git".into(), "status".into()]),
                    ..Default::default()
                },
                "props",
            )
            .unwrap();
        RuleWorld {
            runtime,
            kernel,
            owner,
            other,
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, .. ProptestConfig::default() })]

    /// INVARIANT: a `git status` rule admits a call iff the call is made on
    /// the rule's own thread and its argv starts with exactly the tokens
    /// `git`, `status`. Near-misses (`statusx`, `status;`, a joined string,
    /// another subcommand, shell wrappers) and other threads still need an
    /// approval.
    #[test]
    fn a_session_rule_admits_exactly_its_prefix_on_its_thread(
        argv in proptest::collection::vec(
            proptest::sample::select(vec![
                "git", "status", "statusx", "status;", "git status", "push",
                "rm", "-rf", "/", ";", "&&", "sh", "-c", "--short", "",
            ]),
            1..6,
        ),
        same_thread in any::<bool>(),
    ) {
        let world = rule_world();
        let agent = if same_thread { world.owner } else { world.other };
        let arguments = serde_json::json!({"command": argv[0], "args": &argv[1..]});
        let result = world.runtime.block_on(async {
            world
                .kernel
                .tool_registry
                .authorize_and_acquire_call(&world.kernel.syscall_gate, agent, "run_command", &arguments)
                .await
                .map(|(prepared, _slot)| prepared.approval_rule.is_some())
        });
        let covered = same_thread && argv.len() >= 2 && argv[0] == "git" && argv[1] == "status";
        match result {
            Ok(by_rule) => {
                prop_assert!(covered, "{:?} admitted without a covering rule", argv);
                prop_assert!(by_rule, "{:?} admitted, but not by the rule", argv);
            }
            Err(error) => prop_assert!(!covered, "{:?} covered but refused: {}", argv, error),
        }
    }
}
