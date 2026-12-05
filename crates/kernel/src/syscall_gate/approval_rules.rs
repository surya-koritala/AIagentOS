//! Session-scoped approval rules — the gate's sudo-timestamp stage.
//!
//! Linux analogue: sudo's per-terminal timestamp records (`tty_tickets`) and
//! `sudoers` command specifications. Once a person has authenticated for one
//! command on one terminal, sudo may run *that command* again on *that
//! terminal* for a while without asking; another terminal, another user or
//! another command still asks. Here a person answering a `tool_approval`
//! request may answer "allow for this session" instead of "allow once". The
//! kernel then holds a rule, bound to the one thread (agent) whose call was
//! paused, that lets later calls of the same tool which match a narrow
//! argument matcher pass the approval stage without asking again.
//!
//! What a rule is not:
//!
//! - It is not a capability. A call a rule covers still passes declaration,
//!   namespace, run mode (research-mode lockdown), skill scope, capability
//!   and MAC first, and cgroup admission after. Only the approval stage
//!   consults rules, and only after the exact single-use grants.
//! - It is not wider than one thread. Rules are keyed by the agent and its
//!   gate registration generation, so a re-registered agent (a restart, a
//!   respawn) and every other agent, thread and tenant see none of them.
//! - It is not something an agent can make. Rules are created only through
//!   [`AgentKernelImpl::answer_tool_approval_with_rule`](crate::AgentKernelImpl::answer_tool_approval_with_rule),
//!   which the wire reaches only through an authorized `server_request_answer`
//!   on a paused call. No tool, MCP method or syscall creates one.
//! - Some tools never qualify: anything whose declaration needs an
//!   administrator's approval, deletions, credential access, package
//!   installation, browser and desktop actions (whose approval comes from the
//!   element acted on), peripherals, confirming a memory entry, and a
//!   `run_command` call that asks for a sandbox escalation.
//!
//! Matchers are deliberately narrow:
//!
//! - command tools (`run_command`): an argv-token prefix compared token by
//!   token, never as a raw string or regex, so a rule for `git status` does
//!   not cover `git statusx`, `git status; rm -rf /` (one token
//!   `status;`) or `git push`. A command interpreter or wrapper (`sh`,
//!   `bash`, `python`, `env`, `sudo`, ...) is only ever approved with its
//!   exact arguments;
//! - file tools: a workspace-relative path prefix compared component by
//!   component (`src` covers `src/a.rs`, not `srcx/a.rs`);
//! - everything else: the exact arguments (the call's approval contract
//!   digest).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::SyscallGate;
use crate::tools::ApprovalPolicy;

/// Prefix of a receipt's `approval_source` for a call a rule approved:
/// `session_rule:<rule id>`.
pub const SESSION_RULE_SOURCE_PREFIX: &str = "session_rule:";
/// Most live rules one thread may hold. Creating one more is refused.
pub const MAX_RULES_PER_THREAD: usize = 64;
/// Longest time-to-live a rule may be given (seven days). A rule without a
/// time-to-live lasts as long as the thread's agent stays registered.
pub const MAX_RULE_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;
/// Most argv tokens in a command prefix.
pub const MAX_PREFIX_TOKENS: usize = 32;
const MAX_TOKEN_BYTES: usize = 4096;

/// Programs that run other programs or code from their arguments. A rule for
/// one of these covers only its exact arguments: a prefix such as `sh -c`
/// would cover every command.
const INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "ash",
    "busybox",
    "env",
    "sudo",
    "doas",
    "su",
    "xargs",
    "nohup",
    "timeout",
    "nice",
    "exec",
    "eval",
    "time",
    "watch",
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "lua",
    "pwsh",
    "powershell",
    "cmd",
    "osascript",
    "ssh",
];

/// What a rule matches, as stored and listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleMatcher {
    /// A command whose argv (`command` followed by `args`) begins with these
    /// tokens, compared token by token.
    CommandPrefix {
        /// The tokens.
        argv: Vec<String>,
    },
    /// A file tool whose normalized, workspace-relative `path` is this path
    /// or lies below it, compared component by component.
    PathPrefix {
        /// The path.
        path: String,
    },
    /// Exactly the arguments of the call that was approved (its approval
    /// contract digest).
    ExactArguments {
        /// The contract digest.
        digest: String,
    },
}

/// A session-scoped approval rule as listed to the thread's owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRule {
    /// Rule id, `rule-<uuid>`.
    pub id: String,
    /// The thread (agent) the rule belongs to.
    pub thread_id: String,
    /// The thread's tenant.
    pub tenant_id: String,
    /// The tool.
    pub tool: String,
    /// What it matches.
    pub matcher: RuleMatcher,
    /// Approval level granted (`user`).
    pub level: String,
    /// Who created it: `system` or `<tenant>/<user>`.
    pub created_by: String,
    /// When (RFC 3339).
    pub created_at: String,
    /// When it lapses (RFC 3339); absent: when the thread ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Calls it has approved so far.
    pub uses: u64,
}

/// What a person asks for when answering a `tool_approval` request with
/// "allow for this session". With neither prefix the rule covers the exact
/// arguments of the paused call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRuleRequest {
    /// Argv-token prefix, for command tools. Must be a prefix of the paused
    /// call's argv.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_prefix: Option<Vec<String>>,
    /// Workspace-relative path prefix, for file tools. Must contain the
    /// paused call's path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Lifetime in seconds (at most [`MAX_RULE_TTL_SECONDS`]); absent: until
    /// the thread ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// What a session rule for a paused call could look like, offered with a
/// `tool_approval` request. Absent when the call cannot be approved by a
/// rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRuleOffer {
    /// `command_prefix`, `path_prefix` or `exact_arguments`.
    pub kind: String,
    /// The suggested prefix: argv tokens (as observers see them, stopping
    /// before any token that looks secret), a one-element path, or empty
    /// for `exact_arguments`.
    #[serde(default)]
    pub suggested: Vec<String>,
}

/// The shape of a call the approval stage can compare with a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SubjectShape {
    /// A command: its full argv.
    Command(Vec<String>),
    /// A file tool: its normalized path.
    Path(String),
    /// Anything else: only exact arguments.
    Other,
}

/// A call as the approval stage sees it for rule matching. Computed by the
/// tool registry from the prepared (normalized) request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleSubject {
    /// Digest of the binding (tool name, declaration, resource type and
    /// operation). A rule never carries over to a re-registered tool with
    /// another declaration.
    pub(crate) binding: String,
    /// Whether a rule may approve this call at all.
    pub(crate) eligible: bool,
    /// What a matcher compares.
    pub(crate) shape: SubjectShape,
}

/// One live rule in the gate.
#[derive(Debug, Clone)]
pub(super) struct RuleRecord {
    rule: ApprovalRule,
    registration_revision: u64,
    binding: String,
    level: ApprovalPolicy,
    expires_at: Option<DateTime<Utc>>,
}

impl RuleRecord {
    fn live(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_none_or(|expires| now < expires)
    }

    fn matches(
        &self,
        tool: &str,
        subject: &RuleSubject,
        contract: &str,
        required: ApprovalPolicy,
    ) -> bool {
        if self.rule.tool != tool
            || self.binding != subject.binding
            || !subject.eligible
            || !self.level.satisfies(required)
        {
            return false;
        }
        match (&self.rule.matcher, &subject.shape) {
            (RuleMatcher::CommandPrefix { argv: prefix }, SubjectShape::Command(argv)) => {
                command_prefix_covers(prefix, argv)
            }
            (RuleMatcher::PathPrefix { path: prefix }, SubjectShape::Path(path)) => {
                path_prefix_covers(prefix, path)
            }
            (RuleMatcher::ExactArguments { digest }, _) => digest == contract,
            _ => false,
        }
    }
}

/// Whether `argv` begins with exactly the tokens of `prefix`. An interpreter
/// prefix is never stored (it becomes exact arguments), but the check is
/// repeated here so a hand-built record cannot widen one either.
pub(crate) fn command_prefix_covers(prefix: &[String], argv: &[String]) -> bool {
    if prefix.is_empty() || prefix.len() > argv.len() || argv[..prefix.len()] != *prefix {
        return false;
    }
    !is_interpreter(&prefix[0]) || prefix.len() == argv.len()
}

/// Whether `path` is `prefix` or lies below it, component by component.
/// Both are normalized; a rooted path never matches.
pub(crate) fn path_prefix_covers(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() || is_rooted(prefix) || is_rooted(path) {
        return false;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_rooted(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || path.starts_with('\\')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Whether a program runs other programs or code from its arguments.
pub(crate) fn is_interpreter(program: &str) -> bool {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    // `python3.12`, `pwsh-preview` and similar spellings.
    let stem = base.split(['.', '-']).next().unwrap_or(base);
    INTERPRETERS.contains(&base) || INTERPRETERS.contains(&stem)
}

/// Turn a person's request into the matcher for `subject`, or say why it
/// cannot be one. `contract` is the paused call's approval contract digest.
pub(crate) fn matcher_for(
    request: &SessionRuleRequest,
    subject: &RuleSubject,
    contract: &str,
) -> Result<RuleMatcher, String> {
    if !subject.eligible {
        return Err("this tool cannot be approved for the session; approve the call once".into());
    }
    match (&request.command_prefix, &request.path_prefix) {
        (Some(_), Some(_)) => Err("give a command prefix or a path prefix, not both".into()),
        (Some(prefix), None) => {
            let SubjectShape::Command(argv) = &subject.shape else {
                return Err("a command prefix applies only to command tools".into());
            };
            if prefix.is_empty() || prefix.len() > MAX_PREFIX_TOKENS {
                return Err(format!(
                    "a command prefix needs 1 to {MAX_PREFIX_TOKENS} tokens"
                ));
            }
            if prefix.iter().any(|token| {
                token.is_empty() || token.len() > MAX_TOKEN_BYTES || token.contains('\0')
            }) {
                return Err("a command prefix token is empty, too long or contains NUL".into());
            }
            if prefix.len() > argv.len() || argv[..prefix.len()] != prefix[..] {
                return Err(
                    "the command prefix must be a prefix of the paused call's command".into(),
                );
            }
            if is_interpreter(&prefix[0]) {
                if prefix.len() != argv.len() {
                    return Err(format!(
                        "'{}' runs other programs; a rule for it must name the whole command",
                        prefix[0]
                    ));
                }
                return Ok(RuleMatcher::ExactArguments {
                    digest: contract.to_string(),
                });
            }
            Ok(RuleMatcher::CommandPrefix {
                argv: prefix.clone(),
            })
        }
        (None, Some(prefix)) => {
            let SubjectShape::Path(path) = &subject.shape else {
                return Err("a path prefix applies only to file tools".into());
            };
            if is_rooted(prefix.trim()) {
                return Err("a path prefix must be relative to the workspace".into());
            }
            let normalized = crate::resources::normalize_filesystem_target(prefix)
                .map_err(|error| format!("invalid path prefix: {error}"))?;
            if normalized.is_empty() || normalized == "." || is_rooted(&normalized) {
                return Err("a path prefix must name a directory or file in the workspace".into());
            }
            if !path_prefix_covers(&normalized, path) {
                return Err("the path prefix must contain the paused call's path".into());
            }
            Ok(RuleMatcher::PathPrefix { path: normalized })
        }
        (None, None) => Ok(RuleMatcher::ExactArguments {
            digest: contract.to_string(),
        }),
    }
}

/// The rule offer for a call of this shape, suggested from the arguments as
/// observers see them.
pub(crate) fn offer_for(subject: &RuleSubject) -> Option<SessionRuleOffer> {
    if !subject.eligible {
        return None;
    }
    Some(match &subject.shape {
        SubjectShape::Command(argv) if !argv.first().is_some_and(|p| is_interpreter(p)) => {
            let suggested = argv
                .iter()
                .take(MAX_PREFIX_TOKENS)
                .take_while(|token| crate::receipt::redacted_preview(token) == **token)
                .cloned()
                .collect::<Vec<_>>();
            SessionRuleOffer {
                kind: "command_prefix".into(),
                suggested,
            }
        }
        SubjectShape::Path(path) if !is_rooted(path) => SessionRuleOffer {
            kind: "path_prefix".into(),
            suggested: vec![path.clone()],
        },
        _ => SessionRuleOffer {
            kind: "exact_arguments".into(),
            suggested: Vec::new(),
        },
    })
}

/// Inputs of [`SyscallGate::add_approval_rule`].
pub(crate) struct NewApprovalRule {
    pub(crate) tenant_id: String,
    pub(crate) tool: String,
    pub(crate) matcher: RuleMatcher,
    pub(crate) binding: String,
    pub(crate) level: ApprovalPolicy,
    pub(crate) created_by: String,
    pub(crate) ttl_seconds: Option<u64>,
}

impl SyscallGate {
    /// Install a session rule for `kid`'s current registration. Fails when
    /// the agent is not registered, the level is not `user`, the lifetime is
    /// out of range or the thread already holds [`MAX_RULES_PER_THREAD`].
    pub(crate) fn add_approval_rule(
        &self,
        kid: uuid::Uuid,
        new: NewApprovalRule,
    ) -> Result<ApprovalRule, String> {
        if new.level != ApprovalPolicy::User {
            return Err("only user-level approvals can become session rules".into());
        }
        let now = Utc::now();
        let expires_at = match new.ttl_seconds {
            None => None,
            Some(0) => return Err("a rule's time-to-live must be at least one second".into()),
            Some(seconds) if seconds > MAX_RULE_TTL_SECONDS => {
                return Err(format!(
                    "a rule's time-to-live is at most {MAX_RULE_TTL_SECONDS} seconds"
                ))
            }
            Some(seconds) => Some(now + chrono::Duration::seconds(seconds as i64)),
        };
        let _mutation = self.mutation_lock.lock().unwrap();
        let registration_revision = self
            .records
            .get(&kid)
            .map(|record| record.registration_revision)
            .ok_or_else(|| format!("agent {kid} is not registered with the syscall gate"))?;
        let mut rules = self.approval_rules.entry(kid).or_default();
        rules.retain(|record| {
            record.registration_revision == registration_revision && record.live(now)
        });
        if rules.len() >= MAX_RULES_PER_THREAD {
            return Err(format!(
                "this thread already holds {MAX_RULES_PER_THREAD} session rules; revoke one first"
            ));
        }
        let rule = ApprovalRule {
            id: format!("rule-{}", uuid::Uuid::new_v4()),
            thread_id: kid.to_string(),
            tenant_id: new.tenant_id,
            tool: new.tool,
            matcher: new.matcher,
            level: crate::conversation::approval_policy_name(new.level).to_string(),
            created_by: new.created_by,
            created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            expires_at: expires_at
                .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            uses: 0,
        };
        rules.push(RuleRecord {
            rule: rule.clone(),
            registration_revision,
            binding: new.binding,
            level: new.level,
            expires_at,
        });
        Ok(rule)
    }

    /// The live session rules of `kid`'s current registration.
    pub fn approval_rules(&self, kid: uuid::Uuid) -> Vec<ApprovalRule> {
        let _mutation = self.mutation_lock.lock().unwrap();
        let Some(registration_revision) = self
            .records
            .get(&kid)
            .map(|record| record.registration_revision)
        else {
            return Vec::new();
        };
        let now = Utc::now();
        self.approval_rules
            .get(&kid)
            .map(|rules| {
                rules
                    .iter()
                    .filter(|record| {
                        record.registration_revision == registration_revision && record.live(now)
                    })
                    .map(|record| record.rule.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Revoke one rule of `kid`. Takes effect for every call not yet past
    /// final admission. Returns whether a rule was removed.
    pub(crate) fn revoke_approval_rule(&self, kid: uuid::Uuid, rule_id: &str) -> bool {
        let _mutation = self.mutation_lock.lock().unwrap();
        let Some(mut rules) = self.approval_rules.get_mut(&kid) else {
            return false;
        };
        let before = rules.len();
        rules.retain(|record| record.rule.id != rule_id);
        before != rules.len()
    }

    /// Drop every rule of `kid` (the thread ended).
    pub(crate) fn clear_approval_rules(&self, kid: uuid::Uuid) -> Vec<String> {
        self.approval_rules
            .remove(&kid)
            .map(|(_, rules)| rules.into_iter().map(|record| record.rule.id).collect())
            .unwrap_or_default()
    }

    /// The id of a live rule of `kid` that approves this call. The caller
    /// holds `mutation_lock` when the answer must be stable (final
    /// admission); `consume` then counts the use.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn matching_approval_rule_locked(
        &self,
        kid: uuid::Uuid,
        registration_revision: u64,
        tool: &str,
        subject: &RuleSubject,
        contract: &str,
        required: ApprovalPolicy,
        consume: bool,
    ) -> Option<String> {
        if !subject.eligible {
            return None;
        }
        let now = Utc::now();
        let mut rules = self.approval_rules.get_mut(&kid)?;
        let record = rules.iter_mut().find(|record| {
            record.registration_revision == registration_revision
                && record.live(now)
                && record.matches(tool, subject, contract, required)
        })?;
        if consume {
            record.rule.uses = record.rule.uses.saturating_add(1);
        }
        Some(record.rule.id.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    fn command(text: &str) -> RuleSubject {
        RuleSubject {
            binding: "b".into(),
            eligible: true,
            shape: SubjectShape::Command(tokens(text)),
        }
    }

    #[test]
    fn a_command_prefix_matches_whole_tokens_only() {
        let prefix = tokens("git status");
        assert!(command_prefix_covers(&prefix, &tokens("git status")));
        assert!(command_prefix_covers(
            &prefix,
            &tokens("git status --short")
        ));
        assert!(!command_prefix_covers(&prefix, &tokens("git statusx")));
        assert!(!command_prefix_covers(
            &prefix,
            &tokens("git status; rm -rf /")
        ));
        assert!(!command_prefix_covers(
            &prefix,
            &["git".to_string(), "status; rm -rf /".to_string()]
        ));
        assert!(!command_prefix_covers(&prefix, &tokens("git push")));
        assert!(!command_prefix_covers(&prefix, &tokens("git")));
        assert!(!command_prefix_covers(&prefix, &["git status".to_string()]));
        assert!(!command_prefix_covers(&[], &tokens("git status")));
    }

    #[test]
    fn interpreters_are_only_ever_approved_exactly() {
        for program in [
            "sh",
            "/bin/bash",
            "python3",
            "python3.12",
            "env",
            "sudo",
            "CMD.EXE",
        ] {
            assert!(is_interpreter(program), "{program}");
        }
        assert!(!is_interpreter("git"));
        assert!(!is_interpreter("cargo"));
        let subject = command("sh -c true");
        let request = SessionRuleRequest {
            command_prefix: Some(tokens("sh -c")),
            ..Default::default()
        };
        assert!(matcher_for(&request, &subject, "sha256:x").is_err());
        let request = SessionRuleRequest {
            command_prefix: Some(tokens("sh -c true")),
            ..Default::default()
        };
        assert_eq!(
            matcher_for(&request, &subject, "sha256:x").unwrap(),
            RuleMatcher::ExactArguments {
                digest: "sha256:x".into()
            }
        );
        // A hand-built prefix record still cannot widen an interpreter.
        assert!(!command_prefix_covers(&tokens("sh"), &tokens("sh -c true")));
        assert!(offer_for(&subject).unwrap().kind == "exact_arguments");
    }

    #[test]
    fn a_requested_prefix_must_cover_the_paused_call() {
        let subject = command("git status --short");
        for bad in [
            "git push",
            "git status --long",
            "git status --short extra",
            "gi",
        ] {
            let request = SessionRuleRequest {
                command_prefix: Some(tokens(bad)),
                ..Default::default()
            };
            assert!(matcher_for(&request, &subject, "d").is_err(), "{bad}");
        }
        let request = SessionRuleRequest {
            command_prefix: Some(tokens("git status")),
            ..Default::default()
        };
        assert_eq!(
            matcher_for(&request, &subject, "d").unwrap(),
            RuleMatcher::CommandPrefix {
                argv: tokens("git status")
            }
        );
        let both = SessionRuleRequest {
            command_prefix: Some(tokens("git")),
            path_prefix: Some("src".into()),
            ttl_seconds: None,
        };
        assert!(matcher_for(&both, &subject, "d").is_err());
        let path = SessionRuleRequest {
            path_prefix: Some("src".into()),
            ..Default::default()
        };
        assert!(matcher_for(&path, &subject, "d").is_err());
    }

    #[test]
    fn a_path_prefix_matches_whole_components_inside_the_workspace() {
        assert!(path_prefix_covers("src", "src"));
        assert!(path_prefix_covers("src", "src/lib.rs"));
        assert!(path_prefix_covers("src/a", "src/a/b.rs"));
        assert!(!path_prefix_covers("src", "srcx/lib.rs"));
        assert!(!path_prefix_covers("src", "/src/lib.rs"));
        assert!(!path_prefix_covers("/src", "/src/lib.rs"));
        assert!(!path_prefix_covers("", "src"));
        let subject = RuleSubject {
            binding: "b".into(),
            eligible: true,
            shape: SubjectShape::Path("src/lib.rs".into()),
        };
        for bad in ["/src", "../src", "C:/src", "lib", "src/lib.rs/x", "."] {
            let request = SessionRuleRequest {
                path_prefix: Some(bad.into()),
                ..Default::default()
            };
            assert!(matcher_for(&request, &subject, "d").is_err(), "{bad}");
        }
        let request = SessionRuleRequest {
            path_prefix: Some("./src/".into()),
            ..Default::default()
        };
        assert_eq!(
            matcher_for(&request, &subject, "d").unwrap(),
            RuleMatcher::PathPrefix { path: "src".into() }
        );
    }

    #[test]
    fn an_ineligible_call_gets_no_offer_and_no_rule() {
        let subject = RuleSubject {
            binding: "b".into(),
            eligible: false,
            shape: SubjectShape::Other,
        };
        assert!(offer_for(&subject).is_none());
        assert!(matcher_for(&SessionRuleRequest::default(), &subject, "d").is_err());
    }

    #[test]
    fn the_offer_stops_before_a_secret_looking_token() {
        let offer = offer_for(&command("curl -H token=abc123 https://x")).unwrap();
        assert_eq!(offer.kind, "command_prefix");
        assert_eq!(offer.suggested, tokens("curl -H"));
    }
}
