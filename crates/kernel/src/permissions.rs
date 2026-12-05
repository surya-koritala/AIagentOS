//! Permission System — enforces access control with role-based profiles.
//!
//! Provides predefined profiles (read-only, standard, elevated, full-access),
//! glob-based rule matching, elevation requests, and append-only audit logging.

use std::sync::Mutex;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use crate::resources::ResourceType;
use crate::{AgentId, PermissionError, PermissionProfileId};

/// Access decision for a resource request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessDecision {
    Allowed,
    Denied,
    RequiresApproval,
}

/// A single permission rule within a profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionRule {
    pub resource_type: ResourceType,
    pub operations: Vec<String>,
    pub targets: Option<Vec<String>>,
    pub decision: AccessDecision,
}

/// A named permission profile containing a set of rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionProfile {
    pub id: PermissionProfileId,
    pub name: String,
    pub rules: Vec<PermissionRule>,
}

/// Outcome of an action after the access decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionOutcome {
    Success,
    Failure,
    Pending,
    Timeout,
}

/// An entry in the audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub agent_id: AgentId,
    pub action: String,
    pub resource: String,
    pub decision: AccessDecision,
    pub outcome: ActionOutcome,
}

/// Filter criteria for querying the audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFilter {
    pub agent_id: Option<AgentId>,
    pub resource: Option<String>,
    pub decision: Option<AccessDecision>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

/// The Permission System trait.
#[async_trait::async_trait]
pub trait PermissionSystem: Send + Sync {
    fn check_access(
        &self,
        agent_id: AgentId,
        resource: &ResourceType,
        operation: &str,
        target: Option<&str>,
    ) -> AccessDecision;
    async fn request_elevation(
        &self,
        agent_id: AgentId,
        action: &str,
    ) -> Result<AccessDecision, PermissionError>;
    fn assign_profile(&self, agent_id: AgentId, profile_id: &PermissionProfileId);
    fn get_audit_log(&self, filter: Option<&AuditFilter>) -> Vec<AuditEntry>;
    fn log_action(
        &self,
        agent_id: AgentId,
        action: &str,
        resource: &str,
        decision: AccessDecision,
        outcome: ActionOutcome,
    );
}

/// Operations considered high-risk that always require approval (except full-access).
const HIGH_RISK_OPS: &[&str] = &[
    "delete",
    "execute",
    "install",
    "uninstall",
    "format",
    "sudo",
];

/// Permission profile of an independent verifier that may run done-contract
/// commands: the read-only profile plus `launch`.
pub(crate) const VERIFIER_PROFILE: &str = "verifier";

/// Concrete permission system implementation.
pub struct PermissionManager {
    /// Predefined and custom profiles.
    profiles: DashMap<PermissionProfileId, PermissionProfile>,
    /// Agent-to-profile assignments.
    agent_profiles: DashMap<AgentId, PermissionProfileId>,
    /// Append-only audit log.
    audit_log: Mutex<Vec<AuditEntry>>,
}

impl Default for PermissionManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PermissionManager {
    pub fn new() -> Self {
        let mgr = Self {
            profiles: DashMap::new(),
            agent_profiles: DashMap::new(),
            audit_log: Mutex::new(Vec::new()),
        };
        mgr.register_predefined_profiles();
        mgr
    }

    /// Remove live authorization state for a terminated agent. Audit entries
    /// remain append-only according to the retention policy.
    pub fn purge_agent(&self, agent_id: AgentId) {
        self.agent_profiles.remove(&agent_id);
    }

    pub(crate) fn profile_for_agent(&self, agent: AgentId) -> Option<String> {
        self.agent_profiles
            .get(&agent)
            .map(|profile| profile.value().clone())
    }

    pub(crate) fn with_clone_profile<T>(
        &self,
        agent: AgentId,
        expected: &str,
        commit: impl FnOnce() -> T,
    ) -> Result<T, String> {
        let profile = self
            .agent_profiles
            .get(&agent)
            .ok_or_else(|| "clone parent profile was revoked".to_string())?;
        if profile.value() != expected {
            return Err("clone parent profile changed during creation".into());
        }
        Ok(commit())
    }

    fn register_predefined_profiles(&self) {
        // Read-only: only read operations allowed
        self.profiles.insert(
            "read-only".to_string(),
            PermissionProfile {
                id: "read-only".to_string(),
                name: "Read Only".to_string(),
                rules: vec![
                    PermissionRule {
                        resource_type: ResourceType::Filesystem,
                        operations: vec!["read".to_string(), "list".to_string()],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Network,
                        operations: vec!["get".to_string()],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                ],
            },
        );

        // Standard: read/write but no destructive ops
        self.profiles.insert(
            "standard".to_string(),
            PermissionProfile {
                id: "standard".to_string(),
                name: "Standard".to_string(),
                rules: vec![
                    PermissionRule {
                        resource_type: ResourceType::Filesystem,
                        operations: vec![
                            "read".to_string(),
                            "write".to_string(),
                            "create".to_string(),
                            "create_dir".to_string(),
                            "edit".to_string(),
                            "list".to_string(),
                        ],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Network,
                        operations: vec!["get".to_string(), "post".to_string()],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Application,
                        operations: vec!["launch".to_string()],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Ipc,
                        operations: vec![
                            "send".to_string(),
                            "receive".to_string(),
                            "stat".to_string(),
                            "delegate".to_string(),
                            "delegation_status".to_string(),
                            "complete_delegation".to_string(),
                            "discover".to_string(),
                        ],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                ],
            },
        );

        // Elevated: most operations allowed, destructive require approval
        self.profiles.insert(
            "elevated".to_string(),
            PermissionProfile {
                id: "elevated".to_string(),
                name: "Elevated".to_string(),
                rules: vec![
                    PermissionRule {
                        resource_type: ResourceType::Filesystem,
                        operations: vec![
                            "read".to_string(),
                            "write".to_string(),
                            "create".to_string(),
                            "create_dir".to_string(),
                            "edit".to_string(),
                            "list".to_string(),
                            "delete".to_string(),
                        ],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Network,
                        operations: vec![
                            "get".to_string(),
                            "post".to_string(),
                            "put".to_string(),
                            "delete".to_string(),
                        ],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Application,
                        operations: vec!["launch".to_string()],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Ipc,
                        operations: vec![
                            "send".to_string(),
                            "receive".to_string(),
                            "stat".to_string(),
                            "delegate".to_string(),
                            "delegation_status".to_string(),
                            "complete_delegation".to_string(),
                            "discover".to_string(),
                        ],
                        targets: None,
                        decision: AccessDecision::Allowed,
                    },
                ],
            },
        );

        for (profile, operations) in [
            (
                "read-only",
                vec![
                    "query",
                    "list",
                    "stat",
                    "kv_get",
                    "kv_list",
                    "kv_dir_stat",
                    "kv_stat",
                ],
            ),
            (
                "standard",
                vec![
                    "store",
                    "query",
                    "list",
                    "update",
                    "retract",
                    "confirm",
                    "stat",
                    "kv_get",
                    "kv_put",
                    "kv_list",
                    "kv_dir_stat",
                    "kv_stat",
                ],
            ),
            (
                "elevated",
                vec![
                    "store",
                    "query",
                    "list",
                    "update",
                    "retract",
                    "confirm",
                    "stat",
                    "kv_get",
                    "kv_put",
                    "kv_list",
                    "kv_dir_stat",
                    "kv_stat",
                ],
            ),
        ] {
            self.profiles
                .get_mut(profile)
                .expect("predefined profile")
                .rules
                .push(PermissionRule {
                    resource_type: ResourceType::Memory,
                    operations: operations.into_iter().map(str::to_string).collect(),
                    targets: None,
                    decision: AccessDecision::Allowed,
                });
        }

        // Browser: `read-only` may load and read pages; `standard` and
        // `elevated` may also act on elements. Consequential element actions
        // are stopped at the syscall gate whatever the profile.
        for (profile, read_only) in [
            ("read-only", true),
            ("standard", false),
            ("elevated", false),
        ] {
            self.profiles
                .get_mut(profile)
                .expect("predefined profile")
                .rules
                .push(PermissionRule {
                    resource_type: ResourceType::Browser,
                    operations: crate::browser::BROWSER_OPERATIONS
                        .iter()
                        .filter(|(_, operation_read_only)| *operation_read_only || !read_only)
                        .map(|(operation, _)| (*operation).to_string())
                        .collect(),
                    targets: None,
                    decision: AccessDecision::Allowed,
                });
        }

        // Desktop: `standard` and `elevated` may read and act. `read-only`
        // gets nothing: its capability set has no CAP_EXEC, which every
        // desktop tool requires. Consequential actions are stopped at the
        // syscall gate whatever the profile.
        for profile in ["standard", "elevated"] {
            self.profiles
                .get_mut(profile)
                .expect("predefined profile")
                .rules
                .push(PermissionRule {
                    resource_type: ResourceType::Desktop,
                    operations: crate::desktop::DESKTOP_OPERATIONS
                        .iter()
                        .map(|(operation, _)| (*operation).to_string())
                        .collect(),
                    targets: None,
                    decision: AccessDecision::Allowed,
                });
        }

        // MCP: `standard` and `elevated` may call MCP tools; `read-only` may
        // call only the ones the operator chose to trust as read-only. The
        // syscall gate still applies each tool's capability, MAC and
        // approval declaration whatever the profile.
        for (profile, operations) in [
            ("read-only", &["call_read_only"][..]),
            ("standard", crate::mcp::MCP_OPERATIONS),
            ("elevated", crate::mcp::MCP_OPERATIONS),
        ] {
            self.profiles
                .get_mut(profile)
                .expect("predefined profile")
                .rules
                .push(PermissionRule {
                    resource_type: ResourceType::Mcp,
                    operations: operations.iter().map(|op| (*op).to_string()).collect(),
                    targets: None,
                    decision: AccessDecision::Allowed,
                });
        }

        // Full-access: everything allowed, no approval needed
        self.profiles.insert(
            "full-access".to_string(),
            PermissionProfile {
                id: "full-access".to_string(),
                name: "Full Access".to_string(),
                rules: vec![], // Empty rules = allow everything
            },
        );

        // Verifier: what read-only may do, plus launching a program. It is
        // assigned only to an independent verifier whose parent may itself
        // launch programs (see `spawn_verifier_agent`); the syscall gate's
        // lockdown stage, an exact approval and the verification sandbox
        // decide which program, if any, actually runs.
        let mut rules = self
            .profiles
            .get("read-only")
            .expect("predefined profile")
            .rules
            .clone();
        rules.push(PermissionRule {
            resource_type: ResourceType::Application,
            operations: vec!["launch".to_string()],
            targets: None,
            decision: AccessDecision::Allowed,
        });
        self.profiles.insert(
            VERIFIER_PROFILE.to_string(),
            PermissionProfile {
                id: VERIFIER_PROFILE.to_string(),
                name: "Verifier".to_string(),
                rules,
            },
        );
    }

    fn matches_glob(pattern: &str, target: &str) -> bool {
        if pattern == "*" {
            return true;
        }
        if let Some(prefix) = pattern.strip_suffix('*') {
            return target.starts_with(prefix);
        }
        if let Some(suffix) = pattern.strip_prefix('*') {
            return target.ends_with(suffix);
        }
        pattern == target
    }

    fn find_matching_rule(
        &self,
        profile: &PermissionProfile,
        resource: &ResourceType,
        operation: &str,
        target: Option<&str>,
    ) -> Option<AccessDecision> {
        let equivalent = match (resource, operation) {
            (ResourceType::Filesystem, "stat" | "read_bytes") => "read",
            (ResourceType::Filesystem, "write_bytes") => "write",
            // Composite and convenience operations inherit the decision of the
            // primitive they are built from, so a profile that allows `read`
            // allows `grep`, and one that denies `write` denies `patch`.
            (ResourceType::Filesystem, "grep" | "glob") => "read",
            (ResourceType::Filesystem, "patch") => "edit",
            (ResourceType::Network, "fetch" | "search") => "get",
            (ResourceType::Memory, "todo_read") => "kv_get",
            (ResourceType::Memory, "todo_write") => "kv_put",
            // Reading a skill is a memory read and proposing one is a memory
            // write; no profile gets skills that it could not get memory for.
            (ResourceType::Memory, "skill_load" | "skill_file") => "query",
            (ResourceType::Memory, "skill_propose") => "store",
            _ => operation,
        };
        for rule in &profile.rules {
            if &rule.resource_type != resource {
                continue;
            }
            if !rule
                .operations
                .iter()
                .any(|op| op == operation || op == equivalent || op == "*")
            {
                continue;
            }
            // A target-scoped rule must never match a request that omitted its
            // target. Treating `(Some(patterns), None)` as a match would turn a
            // malformed/confused-deputy request into ambient access.
            match (&rule.targets, target) {
                (Some(_), None) => continue,
                (Some(patterns), Some(target))
                    if !patterns
                        .iter()
                        .any(|pattern| Self::matches_glob(pattern, target)) =>
                {
                    continue;
                }
                _ => {}
            }
            return Some(rule.decision.clone());
        }
        None
    }
}

#[async_trait::async_trait]
impl PermissionSystem for PermissionManager {
    fn check_access(
        &self,
        agent_id: AgentId,
        resource: &ResourceType,
        operation: &str,
        target: Option<&str>,
    ) -> AccessDecision {
        let Some(profile_id) = self
            .agent_profiles
            .get(&agent_id)
            .map(|record| record.value().clone())
        else {
            // Unknown and terminated identities have no ambient authority.
            // Every legitimate creation/rehydration path assigns a profile.
            return AccessDecision::Denied;
        };

        // Full-access bypasses all checks including high-risk
        if profile_id == "full-access" {
            return AccessDecision::Allowed;
        }

        // High-risk operations always require approval (except full-access)
        if HIGH_RISK_OPS.contains(&operation) {
            return AccessDecision::RequiresApproval;
        }

        let profile = match self.profiles.get(&profile_id) {
            Some(p) => p.clone(),
            None => return AccessDecision::Denied,
        };

        // Asking the agent's own user a question reaches no other agent and
        // no host resource, so every defined profile may do it.
        // The same holds for asking a supervising orchestrator, and for asking
        // it to start a sub-agent: the supervisor decides what that agent may
        // do, and it never gets more than the caller.
        if *resource == ResourceType::Ipc
            && matches!(operation, "ask_user" | "ask_parent" | "spawn_agent")
        {
            return AccessDecision::Allowed;
        }

        self.find_matching_rule(&profile, resource, operation, target)
            .unwrap_or(AccessDecision::Denied)
    }

    async fn request_elevation(
        &self,
        _agent_id: AgentId,
        _action: &str,
    ) -> Result<AccessDecision, PermissionError> {
        // In a real implementation, this would prompt the user via the UI.
        // For now, return RequiresApproval to indicate the request was registered.
        Ok(AccessDecision::RequiresApproval)
    }

    fn assign_profile(&self, agent_id: AgentId, profile_id: &PermissionProfileId) {
        self.agent_profiles.insert(agent_id, profile_id.clone());
    }

    fn get_audit_log(&self, filter: Option<&AuditFilter>) -> Vec<AuditEntry> {
        let log = self.audit_log.lock().unwrap();
        match filter {
            None => log.clone(),
            Some(f) => log
                .iter()
                .filter(|entry| {
                    if let Some(aid) = f.agent_id {
                        if entry.agent_id != aid {
                            return false;
                        }
                    }
                    if let Some(ref res) = f.resource {
                        if &entry.resource != res {
                            return false;
                        }
                    }
                    if let Some(ref dec) = f.decision {
                        if &entry.decision != dec {
                            return false;
                        }
                    }
                    if let Some(from) = f.from {
                        if entry.timestamp < from {
                            return false;
                        }
                    }
                    if let Some(to) = f.to {
                        if entry.timestamp > to {
                            return false;
                        }
                    }
                    true
                })
                .cloned()
                .collect(),
        }
    }

    fn log_action(
        &self,
        agent_id: AgentId,
        action: &str,
        resource: &str,
        decision: AccessDecision,
        outcome: ActionOutcome,
    ) {
        let entry = AuditEntry {
            timestamp: Utc::now(),
            agent_id,
            action: action.to_string(),
            resource: resource.to_string(),
            decision,
            outcome,
        };
        self.audit_log.lock().unwrap().push(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_allows_read() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &"read-only".to_string());
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "read", None),
            AccessDecision::Allowed
        );
    }

    #[test]
    fn read_only_denies_write() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &"read-only".to_string());
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "write", None),
            AccessDecision::Denied
        );
    }

    #[test]
    fn standard_allows_write() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &"standard".to_string());
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "write", None),
            AccessDecision::Allowed
        );
    }

    #[test]
    fn the_verifier_profile_is_read_only_plus_launch() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &VERIFIER_PROFILE.to_string());
        for (resource, operation, expected) in [
            (ResourceType::Filesystem, "read", AccessDecision::Allowed),
            (ResourceType::Filesystem, "list", AccessDecision::Allowed),
            (ResourceType::Application, "launch", AccessDecision::Allowed),
            (ResourceType::Filesystem, "write", AccessDecision::Denied),
            (ResourceType::Filesystem, "edit", AccessDecision::Denied),
            // High-risk operations ask for approval under every profile but
            // full-access; the verifier is no exception and gets no grant.
            (
                ResourceType::Filesystem,
                "delete",
                AccessDecision::RequiresApproval,
            ),
            (ResourceType::Network, "post", AccessDecision::Denied),
            (ResourceType::Ipc, "send", AccessDecision::Denied),
            (ResourceType::Memory, "store", AccessDecision::Denied),
        ] {
            assert_eq!(
                mgr.check_access(id, &resource, operation, None),
                expected,
                "{resource:?} {operation}"
            );
        }
    }

    #[test]
    fn predefined_profiles_do_not_grant_unavailable_application_operations() {
        let mgr = PermissionManager::new();
        for profile in ["standard", "elevated"] {
            let id = uuid::Uuid::new_v4();
            mgr.assign_profile(id, &profile.to_string());
            assert_eq!(
                mgr.check_access(id, &ResourceType::Application, "launch", Some("example")),
                AccessDecision::Allowed
            );
            for operation in ["close", "send_input", "read_output"] {
                assert_eq!(
                    mgr.check_access(id, &ResourceType::Application, operation, Some("example")),
                    AccessDecision::Denied,
                    "{profile} must not grant unavailable {operation}"
                );
            }
        }
    }

    #[test]
    fn high_risk_requires_approval() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &"standard".to_string());
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "delete", None),
            AccessDecision::RequiresApproval
        );
    }

    #[test]
    fn full_access_allows_high_risk() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &"full-access".to_string());
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "delete", None),
            AccessDecision::Allowed
        );
    }

    #[test]
    fn audit_log_records_actions() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.log_action(
            id,
            "read file",
            "filesystem",
            AccessDecision::Allowed,
            ActionOutcome::Success,
        );
        let log = mgr.get_audit_log(None);
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].action, "read file");
    }

    #[test]
    fn audit_log_filters() {
        let mgr = PermissionManager::new();
        let id1 = uuid::Uuid::new_v4();
        let id2 = uuid::Uuid::new_v4();
        mgr.log_action(
            id1,
            "read",
            "fs",
            AccessDecision::Allowed,
            ActionOutcome::Success,
        );
        mgr.log_action(
            id2,
            "write",
            "fs",
            AccessDecision::Denied,
            ActionOutcome::Failure,
        );

        let filter = AuditFilter {
            agent_id: Some(id1),
            resource: None,
            decision: None,
            from: None,
            to: None,
        };
        let log = mgr.get_audit_log(Some(&filter));
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].agent_id, id1);
    }

    #[test]
    fn unassigned_agent_is_denied() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "read", None),
            AccessDecision::Denied
        );
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "write", None),
            AccessDecision::Denied
        );
    }

    #[test]
    fn unknown_profile_assignment_is_denied() {
        let mgr = PermissionManager::new();
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &"typo-full-access".to_string());
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "read", None),
            AccessDecision::Denied
        );
        assert_eq!(
            mgr.check_access(id, &ResourceType::Application, "launch", Some("sh")),
            AccessDecision::Denied
        );
    }

    #[test]
    fn target_scoped_rule_does_not_match_a_missing_target() {
        let mgr = PermissionManager::new();
        let profile_id = "target-scoped".to_string();
        mgr.profiles.insert(
            profile_id.clone(),
            PermissionProfile {
                id: profile_id.clone(),
                name: "Target scoped".into(),
                rules: vec![PermissionRule {
                    resource_type: ResourceType::Filesystem,
                    operations: vec!["read".into()],
                    targets: Some(vec!["/safe/*".into()]),
                    decision: AccessDecision::Allowed,
                }],
            },
        );
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &profile_id);

        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "read", None),
            AccessDecision::Denied
        );
        assert_eq!(
            mgr.check_access(id, &ResourceType::Filesystem, "read", Some("/safe/file")),
            AccessDecision::Allowed
        );
    }

    #[test]
    fn filesystem_byte_and_stat_operations_preserve_scoped_policy_decisions() {
        let mgr = PermissionManager::new();
        let profile_id = "scoped-filesystem".to_string();
        mgr.profiles.insert(
            profile_id.clone(),
            PermissionProfile {
                id: profile_id.clone(),
                name: "Scoped filesystem".into(),
                rules: vec![
                    PermissionRule {
                        resource_type: ResourceType::Filesystem,
                        operations: vec!["read".into(), "write".into()],
                        targets: Some(vec!["/private/*".into()]),
                        decision: AccessDecision::Denied,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Filesystem,
                        operations: vec!["write".into()],
                        targets: Some(vec!["/review/*".into()]),
                        decision: AccessDecision::RequiresApproval,
                    },
                    PermissionRule {
                        resource_type: ResourceType::Filesystem,
                        operations: vec!["read".into(), "write".into()],
                        targets: Some(vec!["/*".into()]),
                        decision: AccessDecision::Allowed,
                    },
                ],
            },
        );
        let id = uuid::Uuid::new_v4();
        mgr.assign_profile(id, &profile_id);
        for operation in ["stat", "read_bytes", "write_bytes"] {
            for (target, expected) in [
                (None, AccessDecision::Denied),
                (Some("/private/secret"), AccessDecision::Denied),
                (Some("/public/data"), AccessDecision::Allowed),
            ] {
                assert_eq!(
                    mgr.check_access(id, &ResourceType::Filesystem, operation, target),
                    expected,
                    "{operation} at {target:?}"
                );
            }
        }
        assert_eq!(
            mgr.check_access(
                id,
                &ResourceType::Filesystem,
                "write_bytes",
                Some("/review/data")
            ),
            AccessDecision::RequiresApproval
        );
        mgr.assign_profile(id, &"read-only".to_string());
        assert_eq!(
            mgr.check_access(
                id,
                &ResourceType::Filesystem,
                "write_bytes",
                Some("/public/data")
            ),
            AccessDecision::Denied
        );
    }

    #[test]
    fn glob_matching() {
        assert!(PermissionManager::matches_glob("*", "/any/path"));
        assert!(PermissionManager::matches_glob("/home/*", "/home/user"));
        assert!(PermissionManager::matches_glob("*.txt", "file.txt"));
        assert!(!PermissionManager::matches_glob("/home/*", "/etc/passwd"));
    }
}
