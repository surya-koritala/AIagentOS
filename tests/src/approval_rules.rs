//! Session-scoped approval rules at the syscall gate.
//!
//! A rule lets later calls of one tool on one thread pass the approval stage
//! without asking again, when a narrow matcher covers them. These tests lock
//! what a rule must never do: cover a different command, another thread or
//! tenant, outlive its revocation or its thread, lift a MAC deny or research
//! mode lockdown, or apply to a tool that always needs a person.

use kernel::syscall_gate::{GateDenial, RuleMatcher, SessionRuleRequest};
use kernel::tools::ToolAuthorizationError;
use kernel::{AgentConfig, AgentKernelImpl};
use serde_json::{json, Value};

fn config(name: &str) -> AgentConfig {
    AgentConfig {
        name: name.into(),
        task: "test".into(),
        llm_provider: "stub".into(),
        permission_profile: "full-access".into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: None,
    }
}

fn command(argv: &[&str]) -> Value {
    json!({"command": argv[0], "args": &argv[1..]})
}

fn prefix(argv: &[&str]) -> SessionRuleRequest {
    SessionRuleRequest {
        command_prefix: Some(argv.iter().map(|token| token.to_string()).collect()),
        ..SessionRuleRequest::default()
    }
}

/// The gate's verdict for one call: `Ok(rule id)` when admitted (the rule
/// that approved it, if any) or the denial.
async fn verdict(
    kernel: &AgentKernelImpl,
    agent: uuid::Uuid,
    tool: &str,
    arguments: &Value,
) -> Result<Option<String>, GateDenial> {
    match kernel
        .tool_registry
        .authorize_and_acquire_call(&kernel.syscall_gate, agent, tool, arguments)
        .await
    {
        Ok((prepared, _slot)) => Ok(prepared.approval_rule),
        Err(ToolAuthorizationError::Denied(denial)) => Err(denial),
        Err(other) => panic!("unexpected authorization error: {other}"),
    }
}

fn needs_approval(result: &Result<Option<String>, GateDenial>) -> bool {
    matches!(result, Err(GateDenial::ApprovalRequired { .. }))
}

#[tokio::test]
async fn a_git_status_rule_covers_only_git_status() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel.create_agent_full(config("a")).await.unwrap().id;
    assert!(needs_approval(
        &verdict(&kernel, agent, "run_command", &command(&["git", "status"])).await
    ));
    let rule = kernel
        .grant_session_approval_rule(
            agent,
            "run_command",
            &command(&["git", "status"]),
            &prefix(&["git", "status"]),
            "tenant/alice",
        )
        .unwrap();
    assert_eq!(
        rule.matcher,
        RuleMatcher::CommandPrefix {
            argv: vec!["git".into(), "status".into()]
        }
    );

    for allowed in [
        command(&["git", "status"]),
        command(&["git", "status", "--short"]),
        json!({"command": "git", "args": ["status"], "timeout_secs": 5}),
    ] {
        assert_eq!(
            verdict(&kernel, agent, "run_command", &allowed).await,
            Ok(Some(rule.id.clone())),
            "{allowed}"
        );
    }
    for refused in [
        command(&["git", "statusx"]),
        command(&["git", "status;", "rm", "-rf", "/"]),
        json!({"command": "git", "args": ["status; rm -rf /"]}),
        json!({"command": "git status; rm -rf /"}),
        json!({"command": "git status"}),
        command(&["git", "push"]),
        command(&["git"]),
        command(&["sh", "-c", "git status"]),
        json!({"command": "git", "args": ["status"],
               "escalation": {"justification": "x", "wants": [{"network_host": "example.com"}]}}),
    ] {
        assert!(
            needs_approval(&verdict(&kernel, agent, "run_command", &refused).await),
            "{refused} must still need an approval"
        );
    }
    let listed = kernel.approval_rules(agent);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].uses, 3, "every admitted call is counted");
}

#[tokio::test]
async fn a_rule_never_crosses_threads_or_tenants() {
    let kernel = AgentKernelImpl::new().unwrap();
    let thread_a = kernel
        .create_agent_for_tenant("tenant-a", config("a"))
        .await
        .unwrap()
        .id;
    let thread_b = kernel
        .create_agent_for_tenant("tenant-a", config("b"))
        .await
        .unwrap()
        .id;
    let other_tenant = kernel
        .create_agent_for_tenant("tenant-b", config("c"))
        .await
        .unwrap()
        .id;
    let call = command(&["cargo", "test"]);
    kernel
        .grant_session_approval_rule(
            thread_a,
            "run_command",
            &call,
            &prefix(&["cargo"]),
            "system",
        )
        .unwrap();
    assert!(verdict(&kernel, thread_a, "run_command", &call)
        .await
        .is_ok());
    assert!(needs_approval(
        &verdict(&kernel, thread_b, "run_command", &call).await
    ));
    assert!(needs_approval(
        &verdict(&kernel, other_tenant, "run_command", &call).await
    ));
    assert!(kernel.approval_rules(thread_b).is_empty());
    assert!(kernel.approval_rules(other_tenant).is_empty());
    // Revoking from another thread does nothing.
    let id = kernel.approval_rules(thread_a)[0].id.clone();
    assert!(!kernel.revoke_approval_rule(thread_b, &id).unwrap());
    assert!(verdict(&kernel, thread_a, "run_command", &call)
        .await
        .is_ok());
}

#[tokio::test]
async fn mac_deny_and_research_mode_still_win_over_a_rule() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel.create_agent_full(config("a")).await.unwrap().id;
    let call = command(&["make"]);
    kernel
        .grant_session_approval_rule(agent, "run_command", &call, &prefix(&["make"]), "system")
        .unwrap();
    assert!(verdict(&kernel, agent, "run_command", &call).await.is_ok());

    // Research mode (lockdown) comes before the approval stage.
    kernel.enter_research_mode(agent, "conv-1").unwrap();
    assert!(matches!(
        verdict(&kernel, agent, "run_command", &call).await,
        Err(GateDenial::ChangeRequiresPlanApproval { .. })
    ));
    kernel.leave_run_mode(agent).unwrap();
    assert!(verdict(&kernel, agent, "run_command", &call).await.is_ok());

    // So does MAC.
    let pid = kernel.syscall_gate.pid_of(agent).unwrap();
    kernel
        .syscall_gate
        .label_mac_agent(pid, "subject".into())
        .await;
    kernel
        .syscall_gate
        .load_mac_policy(vec![
            kernel::mac::PolicyRule {
                subject: "subject".into(),
                action: "exec".into(),
                object: "*".into(),
                decision: "deny".into(),
            },
            kernel::mac::PolicyRule {
                subject: "*".into(),
                action: "*".into(),
                object: "*".into(),
                decision: "allow".into(),
            },
        ])
        .await;
    kernel.syscall_gate.set_mac_enforcing(true).await;
    assert!(matches!(
        verdict(&kernel, agent, "run_command", &call).await,
        Err(GateDenial::MacDeny { .. })
    ));
}

#[tokio::test]
async fn tools_that_always_need_a_person_cannot_get_a_rule() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel.create_agent_full(config("a")).await.unwrap().id;
    for (tool, arguments) in [
        ("delete_file", json!({"path": "a.txt"})),
        ("memory_confirm", json!({"id": "m1"})),
    ] {
        let refused = kernel.grant_session_approval_rule(
            agent,
            tool,
            &arguments,
            &SessionRuleRequest::default(),
            "system",
        );
        assert!(refused.is_err(), "{tool} must not be rule-approvable");
    }
    // An interpreter gets no prefix rule.
    assert!(kernel
        .grant_session_approval_rule(
            agent,
            "run_command",
            &command(&["bash", "-c", "ls"]),
            &prefix(&["bash", "-c"]),
            "system",
        )
        .is_err());
    // A prefix must cover the sample call.
    assert!(kernel
        .grant_session_approval_rule(
            agent,
            "run_command",
            &command(&["git", "status"]),
            &prefix(&["git", "push"]),
            "system",
        )
        .is_err());
    assert!(kernel.approval_rules(agent).is_empty());
}

#[tokio::test]
async fn an_exact_rule_covers_only_the_same_arguments() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel.create_agent_full(config("a")).await.unwrap().id;
    let message = json!({"message": "wip"});
    let rule = kernel
        .grant_session_approval_rule(
            agent,
            "git_commit",
            &message,
            &SessionRuleRequest::default(),
            "system",
        )
        .unwrap();
    assert!(matches!(rule.matcher, RuleMatcher::ExactArguments { .. }));
    assert_eq!(
        verdict(&kernel, agent, "git_commit", &message).await,
        Ok(Some(rule.id))
    );
    assert!(needs_approval(
        &verdict(&kernel, agent, "git_commit", &json!({"message": "other"})).await
    ));
    // A command prefix does not apply to a non-command tool.
    assert!(kernel
        .grant_session_approval_rule(agent, "git_commit", &message, &prefix(&["git"]), "system")
        .is_err());
}

#[tokio::test]
async fn a_path_rule_covers_whole_components_below_its_prefix() {
    use kernel::resources::ResourceType;
    use kernel::tools::{ApprovalPolicy, SecurityAction, ToolBinding, ToolSecurity};

    let kernel = AgentKernelImpl::new().unwrap();
    kernel
        .tool_registry
        .register(ToolBinding {
            name: "guarded_write".into(),
            description: "write a file after approval".into(),
            parameters_schema: json!({
                "type": "object",
                "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                "required": ["path"]
            }),
            resource_type: ResourceType::Filesystem,
            operation: "write".into(),
            security: ToolSecurity::argument(SecurityAction::Write, "path")
                .with_approval(ApprovalPolicy::User)
                .sandboxed(),
        })
        .unwrap();
    let agent = kernel.create_agent_full(config("a")).await.unwrap().id;
    let rule = kernel
        .grant_session_approval_rule(
            agent,
            "guarded_write",
            &json!({"path": "src/lib.rs", "content": "x"}),
            &SessionRuleRequest {
                path_prefix: Some("src".into()),
                ..SessionRuleRequest::default()
            },
            "system",
        )
        .unwrap();
    assert_eq!(rule.matcher, RuleMatcher::PathPrefix { path: "src".into() });
    for allowed in ["src/main.rs", "./src/a/b.rs", "src"] {
        assert!(
            verdict(
                &kernel,
                agent,
                "guarded_write",
                &json!({"path": allowed, "content": ""})
            )
            .await
            .is_ok(),
            "{allowed}"
        );
    }
    for refused in ["srcx/main.rs", "/src/main.rs", "docs/a.md"] {
        assert!(
            needs_approval(
                &verdict(&kernel, agent, "guarded_write", &json!({"path": refused})).await
            ),
            "{refused}"
        );
    }
    // Traversal out of the prefix never reaches the approval stage.
    assert!(kernel
        .tool_registry
        .authorize_and_acquire_call(
            &kernel.syscall_gate,
            agent,
            "guarded_write",
            &json!({"path": "src/../etc/passwd"}),
        )
        .await
        .is_err());
}

#[tokio::test]
async fn revocation_and_thread_end_take_effect_at_once() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel.create_agent_full(config("a")).await.unwrap().id;
    let call = command(&["ls"]);
    let rule = kernel
        .grant_session_approval_rule(agent, "run_command", &call, &prefix(&["ls"]), "system")
        .unwrap();
    assert!(verdict(&kernel, agent, "run_command", &call).await.is_ok());
    assert!(kernel.revoke_approval_rule(agent, &rule.id).unwrap());
    assert!(needs_approval(
        &verdict(&kernel, agent, "run_command", &call).await
    ));
    assert!(!kernel.revoke_approval_rule(agent, &rule.id).unwrap());
    let records = kernel.context_manager.approval_rule_records(agent).unwrap();
    assert_eq!(records[0].revoked_reason.as_deref(), Some("revoked"));

    // A rule ends with its thread.
    let second = kernel
        .grant_session_approval_rule(agent, "run_command", &call, &prefix(&["ls"]), "system")
        .unwrap();
    kernel.kill_agent(agent).await.unwrap();
    assert!(kernel.approval_rules(agent).is_empty());
    let records = kernel.context_manager.approval_rule_records(agent).unwrap();
    let ended = records.iter().find(|row| row.rule_id == second.id).unwrap();
    assert_eq!(ended.revoked_reason.as_deref(), Some("thread_ended"));
}

#[tokio::test]
async fn a_rule_with_a_short_ttl_lapses() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel.create_agent_full(config("a")).await.unwrap().id;
    let call = command(&["ls"]);
    let mut request = prefix(&["ls"]);
    request.ttl_seconds = Some(1);
    let rule = kernel
        .grant_session_approval_rule(agent, "run_command", &call, &request, "system")
        .unwrap();
    assert!(rule.expires_at.is_some());
    assert!(verdict(&kernel, agent, "run_command", &call).await.is_ok());
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(needs_approval(
        &verdict(&kernel, agent, "run_command", &call).await
    ));
    request.ttl_seconds = Some(kernel::syscall_gate::MAX_RULE_TTL_SECONDS + 1);
    assert!(kernel
        .grant_session_approval_rule(agent, "run_command", &call, &request, "system")
        .is_err());
}

#[tokio::test]
async fn erasure_removes_rules_and_a_restart_revokes_them() {
    let dir = std::env::temp_dir().join(format!("approval-rules-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("starlings.db");
    let agent;
    {
        let kernel = std::sync::Arc::new(AgentKernelImpl::with_db_path(&path).unwrap());
        agent = kernel.create_agent_full(config("a")).await.unwrap().id;
        kernel
            .grant_session_approval_rule(
                agent,
                "run_command",
                &command(&["ls"]),
                &prefix(&["ls"]),
                "tenant/alice",
            )
            .unwrap();
        let rows = kernel.context_manager.approval_rule_records(agent).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].revoked_at.is_none());
    }
    // A new process starts with no rules, and marks the old ones revoked.
    let kernel = std::sync::Arc::new(AgentKernelImpl::with_db_path(&path).unwrap());
    let runtime = kernel.start_runtime();
    assert!(kernel.approval_rules(agent).is_empty());
    let rows = kernel.context_manager.approval_rule_records(agent).unwrap();
    assert_eq!(rows[0].revoked_reason.as_deref(), Some("restart"));
    runtime.stop();

    // Erasing the agent erases its rule rows.
    let receipt = kernel.erase_agent_data(agent).await.unwrap().unwrap();
    assert_eq!(receipt.deleted_rows.get("approval_rules"), Some(&1));
    assert!(kernel
        .context_manager
        .approval_rule_records(agent)
        .unwrap()
        .is_empty());
    drop(kernel);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tenant_erasure_removes_rules() {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel
        .create_agent_for_tenant("tenant-z", config("a"))
        .await
        .unwrap()
        .id;
    kernel
        .grant_session_approval_rule(
            agent,
            "run_command",
            &command(&["ls"]),
            &prefix(&["ls"]),
            "system",
        )
        .unwrap();
    let receipt = kernel.erase_tenant_data("tenant-z").await.unwrap().unwrap();
    assert_eq!(receipt.deleted_rows.get("approval_rules"), Some(&1));
}

/// No tool an agent can call creates, widens, lists or resolves a rule or an
/// approval: rules come only from a person's answer on the wire or from the
/// trusted in-process API.
#[test]
fn no_tool_reaches_approval_rules() {
    let catalog = kernel::tools::ToolRegistry::default_security_catalog();
    for name in catalog.keys() {
        let lowered = name.to_ascii_lowercase();
        assert!(
            !lowered.contains("approv") && !lowered.contains("rule"),
            "tool '{name}' looks like an approval tool"
        );
    }
    // The approver's identity is never read from the wire.
    let answer: kernel::conversation::ServerRequestAnswer = serde_json::from_value(json!({
        "decision": "approve_session",
        "rule": {"command_prefix": ["git"]},
        "approved_by": "tenant/admin"
    }))
    .unwrap();
    let kernel::conversation::ServerRequestAnswer::ApproveSession { approved_by, .. } = answer
    else {
        panic!("not an approve_session answer");
    };
    assert!(approved_by.is_empty());
}
