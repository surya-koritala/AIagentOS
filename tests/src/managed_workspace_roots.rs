//! Managed-workspace roots are owned per store (#429).
//!
//! Every runtime used to keep its managed workspaces in one shared
//! `<temp>/starlings-workspaces` directory, and booting any store deleted
//! every UUID directory there that its own database did not list as live. A
//! second runtime with a different database (the CLI next to a running
//! server, or two test processes sharing `TMPDIR`) therefore deleted the
//! first runtime's live workspaces. These tests pin the fix: each store
//! reconciles only its own root, derived from its identity.

use std::path::{Path, PathBuf};
use std::process::Command;

use kernel::context::{PersistedAgent, SqliteContextManager, DEFAULT_TENANT};
use kernel::sandbox::SandboxManager;
use kernel::{AgentConfig, AgentKernelImpl, AgentState, IsolationLevel, Priority, SandboxConfig};

/// Set in a child process to name the database it should boot.
const CHILD_DB_ENV: &str = "STARLINGS_TEST_BOOT_STORE_DB";

fn config(name: &str) -> AgentConfig {
    AgentConfig {
        name: name.to_string(),
        task: "managed workspace ownership".to_string(),
        llm_provider: "stub".to_string(),
        permission_profile: "standard".to_string(),
        priority: Priority::default(),
        sandbox_config: None,
    }
}

fn scratch(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("starlings-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn workspace_of(kernel: &AgentKernelImpl, id: kernel::AgentId) -> PathBuf {
    kernel
        .agent_manager
        .get_agent_config(id)
        .and_then(|config| config.sandbox_config)
        .expect("managed sandbox")
        .workspace_dir
}

fn write_note(kernel: &AgentKernelImpl, id: kernel::AgentId, content: &str) {
    let sandbox = kernel
        .sandbox_manager
        .get_sandbox_for_agent(id)
        .expect("live sandbox");
    kernel
        .sandbox_manager
        .execute_filesystem(
            sandbox,
            "write",
            &serde_json::json!({"path": "note.txt", "content": content}),
        )
        .expect("authorized workspace write");
}

fn read_note(kernel: &AgentKernelImpl, id: kernel::AgentId) -> String {
    let sandbox = kernel
        .sandbox_manager
        .get_sandbox_for_agent(id)
        .expect("live sandbox");
    kernel
        .sandbox_manager
        .execute_filesystem(sandbox, "read", &serde_json::json!({"path": "note.txt"}))
        .expect("authorized workspace read")["content"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Child-process half of the cross-process test. Without the environment
/// variable it does nothing, so a normal test run passes it trivially.
#[test]
fn boot_store_named_by_environment() {
    let Some(db) = std::env::var_os(CHILD_DB_ENV) else {
        return;
    };
    let db = PathBuf::from(db);
    drop(AgentKernelImpl::with_db_path(&db).expect("child boot"));
    drop(AgentKernelImpl::with_db_path(&db).expect("child reboot"));
}

/// Boot and reboot the store at `db` in a separate process that shares this
/// process's temporary directory.
fn boot_and_reboot_in_child_process(db: &Path) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "managed_workspace_roots::boot_store_named_by_environment",
            "--test-threads=1",
            "--quiet",
        ])
        .env(CHILD_DB_ENV, db)
        .status()
        .expect("spawn child test process");
    assert!(status.success(), "child store boot failed: {status}");
}

#[test]
fn another_store_booting_in_another_process_keeps_live_workspaces() {
    let root = scratch("wsroot-cross-process");
    let db_a = root.join("a").join("starlings.db");
    let db_b = root.join("b").join("starlings.db");
    another_store_keeps_live_workspaces(&root, &db_a, &db_b);
}

/// Two databases in one directory share its `workspaces` base, as do stores
/// configured with the same `[sandbox] workspace_root`.
#[test]
fn stores_sharing_a_workspace_base_keep_each_others_workspaces() {
    let root = scratch("wsroot-shared-base");
    let db_a = root.join("a.db");
    let db_b = root.join("b.db");
    another_store_keeps_live_workspaces(&root, &db_a, &db_b);
}

fn another_store_keeps_live_workspaces(root: &Path, db_a: &Path, db_b: &Path) {
    let (db_a, db_b) = (db_a.to_path_buf(), db_b.to_path_buf());
    let runtime = tokio::runtime::Runtime::new().unwrap();

    let kernel_a = AgentKernelImpl::with_db_path(&db_a).expect("boot A");
    let id = runtime
        .block_on(kernel_a.create_agent_full(config("store-a")))
        .unwrap()
        .id;
    let workspace = workspace_of(&kernel_a, id);
    write_note(&kernel_a, id, "A's live data");

    // Store B boots, reconciles and restarts while A is alive.
    boot_and_reboot_in_child_process(&db_b);

    assert!(workspace.exists(), "B's boot deleted A's live workspace");
    assert_eq!(read_note(&kernel_a, id), "A's live data");
    write_note(&kernel_a, id, "still writable");

    // A restarts onto the same workspace.
    drop(kernel_a);
    boot_and_reboot_in_child_process(&db_b);
    let kernel_a = AgentKernelImpl::with_db_path(&db_a).expect("reboot A");
    assert_eq!(kernel_a.get_agent_status(id).unwrap(), AgentState::Running);
    assert_eq!(workspace_of(&kernel_a, id), workspace);
    assert_eq!(read_note(&kernel_a, id), "still writable");

    runtime.block_on(kernel_a.stop_agent(id)).unwrap();
    assert!(
        !workspace.exists(),
        "stop still removes the managed workspace"
    );
    drop(kernel_a);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_store_reconciles_its_own_stale_workspaces_and_keeps_its_root() {
    let root = scratch("wsroot-own-stale");
    let db = root.join("starlings.db");
    let runtime = tokio::runtime::Runtime::new().unwrap();

    let kernel = AgentKernelImpl::with_db_path(&db).expect("boot");
    let live = runtime
        .block_on(kernel.create_agent_full(config("live")))
        .unwrap()
        .id;
    let live_workspace = workspace_of(&kernel, live);
    let store_root = live_workspace.parent().unwrap().to_path_buf();
    // A crash between workspace creation and the agent row leaves an orphan.
    let orphan = store_root.join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("partial"), b"orphan").unwrap();
    drop(kernel);

    let kernel = AgentKernelImpl::with_db_path(&db).expect("reboot");
    assert!(!orphan.exists(), "a store's own orphan is reconciled");
    assert!(live_workspace.exists());
    assert_eq!(workspace_of(&kernel, live), live_workspace);
    // The same store at the same path keeps the same root across restarts.
    let next = runtime
        .block_on(kernel.create_agent_full(config("next")))
        .unwrap()
        .id;
    assert_eq!(
        workspace_of(&kernel, next).parent(),
        Some(store_root.as_path())
    );

    for id in [live, next] {
        runtime.block_on(kernel.stop_agent(id)).unwrap();
    }
    drop(kernel);
    std::fs::remove_dir_all(root).unwrap();
}

fn legacy_workspace() -> PathBuf {
    let workspace = std::env::temp_dir()
        .join("starlings-workspaces")
        .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&workspace).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&workspace, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(workspace.join(".starlings-managed"), b"").unwrap();
    std::fs::write(workspace.join("note.txt"), "legacy data").unwrap();
    workspace
}

#[test]
fn legacy_shared_root_workspaces_are_never_swept() {
    let root = scratch("wsroot-legacy");
    let unreferenced = legacy_workspace();
    let referenced = legacy_workspace();

    // Seed a store whose running agent still uses a legacy workspace.
    let db = root.join("starlings.db");
    let agent = uuid::Uuid::new_v4();
    {
        let context = SqliteContextManager::new(&db).expect("seed store");
        let now = chrono::Utc::now();
        context
            .save_agent(&PersistedAgent {
                id: agent,
                session_id: uuid::Uuid::new_v4(),
                tenant_id: DEFAULT_TENANT.to_string(),
                name: "legacy".into(),
                task: "legacy workspace migration".into(),
                llm_provider: "stub".into(),
                permission_profile: "standard".into(),
                priority: Priority::default().value(),
                status: serde_json::to_string(&AgentState::Running).unwrap(),
                sandbox_config_json: Some(
                    serde_json::to_string(&SandboxConfig {
                        workspace_dir: referenced.clone(),
                        allowed_network_hosts: Some(Vec::new()),
                        max_disk_usage_bytes: Some(1024 * 1024),
                        max_memory_bytes: Some(1024 * 1024),
                        isolation_level: IsolationLevel::Filesystem,
                        container_image: None,
                    })
                    .unwrap(),
                ),
                created_at: now,
                last_activity_at: now,
            })
            .unwrap();
    }

    let kernel = AgentKernelImpl::with_db_path(&db).expect("boot");
    // The unreferenced legacy workspace may belong to another store: kept.
    assert!(unreferenced.join("note.txt").exists());
    // The referenced one keeps working for its agent (migration path).
    assert_eq!(kernel.get_agent_status(agent).unwrap(), AgentState::Running);
    assert_eq!(read_note(&kernel, agent), "legacy data");
    drop(kernel);

    // A different store booting never touches either one.
    let other = AgentKernelImpl::with_db_path(&root.join("other.db")).expect("other");
    assert!(unreferenced.join("note.txt").exists());
    assert!(referenced.join("note.txt").exists());
    drop(other);

    // Stopping the agent that owns the legacy workspace still removes it.
    let kernel = AgentKernelImpl::with_db_path(&db).expect("reboot");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(kernel.stop_agent(agent)).unwrap();
    assert!(!referenced.exists());
    drop(kernel);

    std::fs::remove_dir_all(unreferenced).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn in_memory_kernels_in_one_process_have_private_roots() {
    let a = AgentKernelImpl::new().unwrap();
    let b = AgentKernelImpl::new().unwrap();
    let in_a = a.create_agent_full(config("in-a")).await.unwrap().id;
    let in_b = b.create_agent_full(config("in-b")).await.unwrap().id;
    let workspace_a = workspace_of(&a, in_a);
    let workspace_b = workspace_of(&b, in_b);
    assert_ne!(workspace_a.parent(), workspace_b.parent());
    write_note(&a, in_a, "a");

    // Reconciliation in B looks only at B's root.
    b.rehydrate_agents().await.unwrap();
    assert_eq!(read_note(&a, in_a), "a");
    assert!(workspace_b.exists());

    // Dropping an in-memory kernel removes its root and nothing else.
    let root_b = workspace_b.parent().unwrap().to_path_buf();
    drop(b);
    assert!(!root_b.exists());
    assert_eq!(read_note(&a, in_a), "a");
    let root_a = workspace_a.parent().unwrap().to_path_buf();
    drop(a);
    assert!(!root_a.exists());
}
