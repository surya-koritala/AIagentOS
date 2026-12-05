//! Private workspaces for write-capable sub-agents (`kernel::overlay`):
//! parallel writers do not collide, the parent receives each child's changes
//! as a patch, nothing reaches the parent's workspace except through the
//! gated `apply_patch` call, and the copies are removed with the child.
//!
//! Tool calls are made directly through the gate; no model is involved.

use kernel::agent::AgentKernel;
use kernel::overlay::FileChangeKind;
use kernel::resources::ResourceBroker;
use kernel::supervisor::SubagentSpec;
use kernel::{AgentId, AgentKernelImpl, IsolationLevel};
use serde_json::{json, Value};

async fn gated(
    kernel: &AgentKernelImpl,
    agent: AgentId,
    name: &str,
    arguments: Value,
) -> Result<Value, String> {
    let (prepared, _slot) = kernel
        .tool_registry
        .authorize_and_acquire_call(&kernel.syscall_gate, agent, name, &arguments)
        .await
        .map_err(|error| error.to_string())?;
    match kernel.resource_broker.execute(prepared.request).await {
        Ok(response) if response.success => Ok(response.data),
        Ok(response) => Err(response.error.unwrap_or_default()),
        Err(error) => Err(error.to_string()),
    }
}

fn spec(name: &str, read_only: bool, private_workspace: bool) -> SubagentSpec {
    SubagentSpec {
        name: name.into(),
        task: "edit".into(),
        read_only,
        drop_capabilities: Vec::new(),
        private_workspace,
    }
}

async fn parent(label: &str) -> (AgentKernelImpl, AgentId, std::path::PathBuf) {
    let kernel = AgentKernelImpl::new().unwrap();
    let workspace = crate::core_tools::temp_workspace(label);
    std::fs::write(workspace.join("shared.txt"), "base\n").unwrap();
    let config = crate::core_tools::agent_config(
        "parent",
        "full-access",
        &workspace,
        IsolationLevel::Trusted,
    );
    let parent = kernel.create_agent_full(config).await.unwrap().id;
    (kernel, parent, workspace)
}

#[tokio::test]
async fn parallel_writers_do_not_collide_and_nothing_is_applied_without_the_gate() {
    let (kernel, parent, workspace) = parent("fork-parallel").await;
    let first = kernel
        .spawn_supervised_agent(parent, spec("first", false, true))
        .await
        .unwrap();
    let second = kernel
        .spawn_supervised_agent(parent, spec("second", false, true))
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        gated(
            &kernel,
            first,
            "write_file",
            json!({"path": "shared.txt", "content": "first\n"})
        ),
        gated(
            &kernel,
            second,
            "write_file",
            json!({"path": "shared.txt", "content": "second\n"})
        ),
    );
    a.unwrap();
    b.unwrap();
    gated(
        &kernel,
        second,
        "write_file",
        json!({"path": "extra.txt", "content": "only second\n"}),
    )
    .await
    .unwrap();

    // Neither child touched the parent's workspace.
    assert_eq!(
        std::fs::read_to_string(workspace.join("shared.txt")).unwrap(),
        "base\n"
    );
    assert!(!workspace.join("extra.txt").exists());
    let first_dir = kernel
        .sandbox_manager
        .workspace_dir_for_agent(first)
        .unwrap();
    let second_dir = kernel
        .sandbox_manager
        .workspace_dir_for_agent(second)
        .unwrap();
    assert_ne!(first_dir, second_dir);
    assert!(!first_dir.starts_with(&workspace));
    assert_eq!(
        std::fs::read_to_string(first_dir.join("shared.txt")).unwrap(),
        "first\n"
    );
    assert_eq!(
        std::fs::read_to_string(second_dir.join("shared.txt")).unwrap(),
        "second\n"
    );

    // The parent receives each child's diff.
    let first_changes = kernel
        .subagent_workspace_changes(parent, first)
        .await
        .unwrap();
    assert_eq!(first_changes.files.len(), 1);
    assert_eq!(first_changes.files[0].change, FileChangeKind::Modified);
    let second_changes = kernel
        .subagent_workspace_changes(parent, second)
        .await
        .unwrap();
    let paths: Vec<&str> = second_changes
        .files
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, vec!["extra.txt", "shared.txt"]);
    // Another agent cannot read a child's changes as if it were the parent.
    assert!(kernel
        .subagent_workspace_changes(second, first)
        .await
        .is_err());

    // The parent applies the first patch through the gated apply_patch.
    gated(
        &kernel,
        parent,
        "apply_patch",
        first_changes.patch.clone().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(workspace.join("shared.txt")).unwrap(),
        "first\n"
    );
    // The second child's edit of the same file is now a conflict: it is
    // reported, left out of the patch, and its stale patch does not apply.
    let again = kernel
        .subagent_workspace_changes(parent, second)
        .await
        .unwrap();
    let shared = again.files.iter().find(|f| f.path == "shared.txt").unwrap();
    assert!(shared.conflict);
    let stale = gated(
        &kernel,
        parent,
        "apply_patch",
        second_changes.patch.unwrap(),
    )
    .await;
    assert!(stale.is_err(), "{stale:?}");
    assert_eq!(
        std::fs::read_to_string(workspace.join("shared.txt")).unwrap(),
        "first\n"
    );
    // The non-conflicting part still applies.
    gated(&kernel, parent, "apply_patch", again.patch.unwrap())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(workspace.join("extra.txt")).unwrap(),
        "only second\n"
    );
}

#[tokio::test]
async fn a_read_only_sub_agent_shares_the_parent_workspace() {
    let (kernel, parent, workspace) = parent("fork-reader").await;
    // `private_workspace` is ignored for a read-only child.
    let reader = kernel
        .spawn_supervised_agent(parent, spec("reader", true, true))
        .await
        .unwrap();
    assert_eq!(
        kernel
            .sandbox_manager
            .workspace_dir_for_agent(reader)
            .unwrap(),
        kernel
            .sandbox_manager
            .workspace_dir_for_agent(parent)
            .unwrap()
    );
    let read = gated(&kernel, reader, "read_file", json!({"path": "shared.txt"}))
        .await
        .unwrap();
    assert!(read.to_string().contains("base"));
    assert!(gated(
        &kernel,
        reader,
        "write_file",
        json!({"path": "shared.txt", "content": "x"})
    )
    .await
    .is_err());
    assert!(kernel
        .subagent_workspace_changes(parent, reader)
        .await
        .is_err());
    assert_eq!(
        std::fs::read_to_string(workspace.join("shared.txt")).unwrap(),
        "base\n"
    );
}

#[tokio::test]
async fn private_workspaces_are_removed_with_the_child_and_at_shutdown() {
    let (kernel, parent, _workspace) = parent("fork-cleanup").await;
    let killed = kernel
        .spawn_supervised_agent(parent, spec("killed", false, true))
        .await
        .unwrap();
    let kept = kernel
        .spawn_supervised_agent(parent, spec("kept", false, true))
        .await
        .unwrap();
    let killed_dir = kernel
        .sandbox_manager
        .workspace_dir_for_agent(killed)
        .unwrap();
    let kept_dir = kernel
        .sandbox_manager
        .workspace_dir_for_agent(kept)
        .unwrap();
    assert!(killed_dir.join("shared.txt").is_file());
    kernel.kill_agent(killed).await.unwrap();
    assert!(!killed_dir.exists(), "killing the child removes its copy");
    assert!(kept_dir.exists());
    kernel.shutdown().await.unwrap();
    assert!(!kept_dir.exists(), "shutdown removes every copy");
}

#[tokio::test]
async fn a_workspace_over_the_disk_budget_is_refused_with_a_clear_error() {
    let kernel = AgentKernelImpl::new().unwrap();
    let workspace = crate::core_tools::temp_workspace("fork-limit");
    std::fs::write(workspace.join("big.bin"), vec![0u8; 64 * 1024]).unwrap();
    let mut config = crate::core_tools::agent_config(
        "parent",
        "full-access",
        &workspace,
        IsolationLevel::Trusted,
    );
    if let Some(sandbox) = config.sandbox_config.as_mut() {
        sandbox.max_disk_usage_bytes = Some(16 * 1024);
    }
    let parent = kernel.create_agent_full(config).await.unwrap().id;
    let error = kernel
        .spawn_supervised_agent(parent, spec("big", false, true))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("too large"), "{error}");
    // The half-made child was killed, and its partial copy removed.
    for agent in kernel.agent_manager.list_agents(None) {
        if agent.name == "big" {
            assert_eq!(agent.state, kernel::AgentState::Stopped, "{agent:?}");
            assert!(kernel
                .sandbox_manager
                .workspace_dir_for_agent(agent.id)
                .is_none());
        }
    }
}
