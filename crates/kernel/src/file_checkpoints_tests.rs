//! Tests for file checkpoints, rewind and dry-run.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use proptest::prelude::*;
use serde_json::{json, Value};

use super::*;
use crate::connector::{LlmResponse, LlmSession, StandardMessage, ToolDefinition};
use crate::execution::AgentExecutor;
use crate::receipt::tests::{agent_config, install_script, text, tool_call};
use crate::resources::{
    ResourceBroker, ResourceCapability, ResourceProvider, ResourceRequest, ResourceResponse,
    ResourceType,
};
use crate::tools::{ApprovalPolicy, DryRunOutcome, GateStage};
use crate::{AgentKernelImpl, ConnectorError, ProviderId, ResourceError};

const CONVERSATION: &str = "conversation-a";

async fn kernel_with_agent(profile: &str) -> (AgentKernelImpl, AgentId) {
    let kernel = AgentKernelImpl::new().unwrap();
    let agent = kernel
        .create_agent_full(agent_config("editor", profile))
        .await
        .unwrap()
        .id;
    (kernel, agent)
}

/// Run one tool call through the gate and the broker, as step `step` of
/// `turn` in `conversation`. Approval-gated tools are approved first.
async fn call_in(
    kernel: &AgentKernelImpl,
    agent: AgentId,
    conversation: &str,
    turn: &str,
    step: u32,
    name: &str,
    arguments: Value,
) -> Result<Value, String> {
    let needs_approval = kernel
        .tool_registry
        .security(name)
        .is_some_and(|security| security.approval_policy != ApprovalPolicy::None);
    if needs_approval {
        kernel
            .approve_tool_call(agent, name, &arguments, ApprovalPolicy::Administrator)
            .map_err(|error| error.to_string())?;
    }
    let (prepared, _slot) = kernel
        .tool_registry
        .authorize_and_acquire_call(&kernel.syscall_gate, agent, name, &arguments)
        .await
        .map_err(|error| error.to_string())?;
    let scope = StepScope::for_tool_call(conversation, turn, step, format!("call-{step}"), name);
    let response = with_step_scope(scope, kernel.resource_broker.execute(prepared.request))
        .await
        .map_err(|error| error.to_string())?;
    if response.success {
        Ok(response.data)
    } else {
        Err(response.error.unwrap_or_default())
    }
}

async fn call(
    kernel: &AgentKernelImpl,
    agent: AgentId,
    step: u32,
    name: &str,
    arguments: Value,
) -> Value {
    call_in(kernel, agent, CONVERSATION, "turn-1", step, name, arguments)
        .await
        .unwrap_or_else(|error| panic!("{name} failed: {error}"))
}

fn workspace(kernel: &AgentKernelImpl, agent: AgentId) -> PathBuf {
    kernel.agent_workspace(agent).unwrap()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn ids(kernel: &AgentKernelImpl, agent: AgentId) -> Vec<CheckpointId> {
    kernel
        .list_checkpoints(agent, Some(CONVERSATION))
        .iter()
        .map(|summary| summary.id)
        .collect()
}

// ─── Rewind of each file operation ───────────────────────────────────────────

#[tokio::test]
async fn rewind_restores_overwrite_edit_create_delete_patch_and_directories() {
    let (kernel, agent) = kernel_with_agent("elevated").await;
    let root = workspace(&kernel, agent);
    // Pre-existing state, including bytes that are not UTF-8 and a mode.
    let binary: Vec<u8> = vec![0, 159, 146, 150, 255, 10, 13, 0];
    std::fs::write(root.join("data.bin"), &binary).unwrap();
    std::fs::write(root.join("notes.txt"), "alpha\nbeta\n").unwrap();
    std::fs::write(root.join("old.txt"), "to be moved\n").unwrap();
    std::fs::write(root.join("doomed.txt"), "to be deleted\n").unwrap();
    #[cfg(unix)]
    {
        set_mode(&root.join("notes.txt"), 0o640);
        set_mode(&root.join("doomed.txt"), 0o755);
    }

    // 1: overwrite
    call(
        &kernel,
        agent,
        1,
        "write_file",
        json!({"path": "notes.txt", "content": "overwritten"}),
    )
    .await;
    // 2: binary overwrite
    call(
        &kernel,
        agent,
        2,
        "write_file",
        json!({"path": "data.bin", "content": "text now"}),
    )
    .await;
    // 3: edit
    call(
        &kernel,
        agent,
        3,
        "edit_file",
        json!({"path": "notes.txt", "search": "overwritten", "replace": "edited"}),
    )
    .await;
    // 4: create in nested new directories
    call(
        &kernel,
        agent,
        4,
        "apply_patch",
        json!({"path": ".", "operations": [
            {"op": "create", "path": "deep/er/new.txt", "content": "fresh\n"},
            {"op": "update", "path": "notes.txt", "hunks": [{"search": "edited", "replace": "patched"}]},
            {"op": "move", "path": "old.txt", "to": "moved/renamed.txt"}
        ]}),
    )
    .await;
    // 5: create_file
    call(
        &kernel,
        agent,
        5,
        "create_file",
        json!({"path": "created.txt", "content": "made"}),
    )
    .await;
    // 6: delete (trash)
    call(
        &kernel,
        agent,
        6,
        "delete_file",
        json!({"path": "doomed.txt"}),
    )
    .await;
    // 7: nested directories
    call(
        &kernel,
        agent,
        7,
        "create_directory",
        json!({"path": "a/b/c"}),
    )
    .await;

    assert_eq!(
        std::fs::read_to_string(root.join("notes.txt")).unwrap(),
        "patched"
    );
    assert!(!root.join("doomed.txt").exists());
    assert!(root.join("moved/renamed.txt").exists());
    assert!(root.join("a/b/c").is_dir());

    let listed = kernel.list_checkpoints(agent, Some(CONVERSATION));
    assert_eq!(listed.len(), 7, "{listed:#?}");
    assert!(listed.iter().all(|summary| summary.restorable));
    assert_eq!(
        listed
            .iter()
            .map(|summary| summary.tool.as_str())
            .collect::<Vec<_>>(),
        vec![
            "write_file",
            "write_file",
            "edit_file",
            "apply_patch",
            "create_file",
            "delete_file",
            "create_directory"
        ]
    );
    assert_eq!(listed[3].step_index, 4);
    assert_eq!(listed[3].turn.as_deref(), Some("turn-1"));
    assert_eq!(
        listed[3].paths,
        vec![
            "deep",
            "deep/er",
            "deep/er/new.txt",
            "moved",
            "moved/renamed.txt",
            "notes.txt",
            "old.txt"
        ]
    );
    assert_eq!(listed[6].paths, vec!["a", "a/b", "a/b/c"]);

    // The deleted file's content is in the trash (blob store), not gone.
    let record = kernel.checkpoint_store().get(agent, listed[5].id).unwrap();
    assert!(record.changes[0].restorable);
    assert_eq!(record.changes[0].after, FileState::Absent);

    // Rewind everything: all seven steps are undone, newest first.
    let report = kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            listed[0].id,
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert!(report.clean(), "{report:#?}");
    assert_eq!(
        report.undone,
        listed
            .iter()
            .rev()
            .map(|summary| summary.id)
            .collect::<Vec<_>>()
    );
    assert_eq!(std::fs::read(root.join("data.bin")).unwrap(), binary);
    assert_eq!(
        std::fs::read_to_string(root.join("notes.txt")).unwrap(),
        "alpha\nbeta\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("old.txt")).unwrap(),
        "to be moved\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("doomed.txt")).unwrap(),
        "to be deleted\n"
    );
    #[cfg(unix)]
    {
        assert_eq!(mode(&root.join("notes.txt")), 0o640);
        assert_eq!(mode(&root.join("doomed.txt")), 0o755);
    }
    for gone in ["created.txt", "deep", "moved", "a"] {
        assert!(!root.join(gone).exists(), "{gone} should have been removed");
    }
    let mut left: Vec<String> = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != ".starlings-managed")
        .collect();
    left.sort();
    assert_eq!(left, vec!["data.bin", "doomed.txt", "notes.txt", "old.txt"]);

    // Rewind of the rewind (redo) brings every step's result back.
    let redo = kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            report.rewind_checkpoint.unwrap(),
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert!(redo.clean(), "{redo:#?}");
    assert_eq!(
        std::fs::read_to_string(root.join("notes.txt")).unwrap(),
        "patched"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("data.bin")).unwrap(),
        "text now"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("deep/er/new.txt")).unwrap(),
        "fresh\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("moved/renamed.txt")).unwrap(),
        "to be moved\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("created.txt")).unwrap(),
        "made"
    );
    assert!(!root.join("old.txt").exists());
    assert!(!root.join("doomed.txt").exists());
    assert!(root.join("a/b/c").is_dir());

    // The rewinds are in the audit log.
    use crate::observability::ObservabilityEngine;
    let audited = kernel.observability.get_activity_log(agent, None);
    assert_eq!(
        audited
            .iter()
            .filter(|action| action.action_type == "rewind")
            .count(),
        2
    );
}

#[tokio::test]
async fn multi_step_rewind_stops_just_before_the_chosen_step_and_undo_takes_one() {
    let (kernel, agent) = kernel_with_agent("standard").await;
    let root = workspace(&kernel, agent);
    for (step, content) in [(1, "one"), (2, "two"), (3, "three")] {
        call(
            &kernel,
            agent,
            step,
            "write_file",
            json!({"path": "f.txt", "content": content}),
        )
        .await;
    }
    let steps = ids(&kernel, agent);
    assert_eq!(steps.len(), 3);

    // /undo: only the last step.
    let undo = kernel
        .undo_last_step(agent, Some(CONVERSATION), RewindOptions::default())
        .await
        .unwrap();
    assert_eq!(undo.undone, vec![steps[2]]);
    assert_eq!(std::fs::read_to_string(root.join("f.txt")).unwrap(), "two");

    // A preview changes nothing.
    let preview = kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            steps[1],
            RewindOptions {
                preview: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(!preview.applied);
    assert_eq!(preview.files[0].action, RewindAction::Restored);
    assert_eq!(std::fs::read_to_string(root.join("f.txt")).unwrap(), "two");

    // Rewind to step 2: the file is as step 1 left it.
    kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            steps[1],
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(root.join("f.txt")).unwrap(), "one");

    // Rewind to step 1: the file did not exist.
    kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            steps[0],
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert!(!root.join("f.txt").exists());
}

#[tokio::test]
async fn rewind_reports_a_conflict_when_the_file_was_changed_outside() {
    let (kernel, agent) = kernel_with_agent("standard").await;
    let root = workspace(&kernel, agent);
    std::fs::write(root.join("kept.txt"), "original").unwrap();
    std::fs::write(root.join("other.txt"), "original").unwrap();
    call(
        &kernel,
        agent,
        1,
        "write_file",
        json!({"path": "kept.txt", "content": "by the agent"}),
    )
    .await;
    call(
        &kernel,
        agent,
        2,
        "write_file",
        json!({"path": "other.txt", "content": "by the agent"}),
    )
    .await;
    // Someone else edits one of the files afterwards.
    std::fs::write(root.join("kept.txt"), "by a human").unwrap();

    let first = ids(&kernel, agent)[0];
    let report = kernel
        .rewind_files(agent, Some(CONVERSATION), first, RewindOptions::default())
        .await
        .unwrap();
    assert!(!report.clean());
    let conflicts = report.conflicts();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].path, "kept.txt");
    assert_eq!(
        std::fs::read_to_string(root.join("kept.txt")).unwrap(),
        "by a human",
        "a conflicting file is never overwritten silently"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("other.txt")).unwrap(),
        "original"
    );

    // With force the earlier content wins.
    let forced = kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            first,
            RewindOptions {
                force: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(forced.clean(), "{forced:#?}");
    assert_eq!(
        std::fs::read_to_string(root.join("kept.txt")).unwrap(),
        "original"
    );
}

#[tokio::test]
async fn file_over_the_size_cap_is_not_restorable_and_is_left_untouched() {
    let (kernel, agent) = kernel_with_agent("elevated").await;
    kernel.set_checkpoint_limits(CheckpointLimits {
        max_file_bytes: 16,
        max_trash_file_bytes: 32,
        ..CheckpointLimits::default()
    });
    let root = workspace(&kernel, agent);
    let big = "x".repeat(64);
    std::fs::write(root.join("big.txt"), &big).unwrap();
    std::fs::write(root.join("small.txt"), "tiny").unwrap();
    std::fs::write(root.join("trash-me.txt"), "y".repeat(24)).unwrap();
    std::fs::write(root.join("too-big-to-trash.txt"), "z".repeat(40)).unwrap();
    call(
        &kernel,
        agent,
        1,
        "write_file",
        json!({"path": "big.txt", "content": "replaced"}),
    )
    .await;
    call(
        &kernel,
        agent,
        2,
        "write_file",
        json!({"path": "small.txt", "content": "replaced"}),
    )
    .await;
    // Deletes use the larger trash cap.
    call(
        &kernel,
        agent,
        3,
        "delete_file",
        json!({"path": "trash-me.txt"}),
    )
    .await;
    call(
        &kernel,
        agent,
        4,
        "delete_file",
        json!({"path": "too-big-to-trash.txt"}),
    )
    .await;

    let listed = kernel.list_checkpoints(agent, Some(CONVERSATION));
    assert_eq!(
        listed
            .iter()
            .map(|summary| summary.restorable)
            .collect::<Vec<_>>(),
        vec![false, true, true, false]
    );
    assert!(listed[0].note.as_deref().unwrap().contains("size cap"));
    // The digest of the unrestorable content is still recorded.
    let record = kernel.checkpoint_store().get(agent, listed[0].id).unwrap();
    assert_eq!(
        record.changes[0].before.digest().unwrap(),
        crate::resources::opaque_identity(big.as_bytes())
    );

    let report = kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            listed[0].id,
            RewindOptions::default(),
        )
        .await
        .unwrap();
    let not_restorable: Vec<&str> = report
        .not_restorable()
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(not_restorable, vec!["big.txt", "too-big-to-trash.txt"]);
    assert_eq!(
        std::fs::read_to_string(root.join("big.txt")).unwrap(),
        "replaced",
        "an unrestorable file is left as it is"
    );
    assert!(!root.join("too-big-to-trash.txt").exists());
    assert_eq!(
        std::fs::read_to_string(root.join("small.txt")).unwrap(),
        "tiny"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("trash-me.txt")).unwrap(),
        "y".repeat(24)
    );
}

// ─── Store: dedupe, eviction, persistence ────────────────────────────────────

fn store_step(
    store: &Arc<CheckpointStore>,
    root: &Path,
    agent: AgentId,
    path: &str,
    content: &str,
) {
    let pending = store.begin_paths(root, &[path.to_string()], false).unwrap();
    std::fs::write(root.join(path), content).unwrap();
    store.commit(
        pending,
        StepMeta {
            agent,
            scope: Some(StepScope::for_tool_call(
                CONVERSATION,
                "t",
                1,
                "c",
                "write_file",
            )),
            operation: "write".into(),
            step: StepKind::FileTool,
        },
    );
}

#[test]
fn blob_store_deduplicates_identical_content() {
    let store = CheckpointStore::ephemeral(CheckpointLimits::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let agent = uuid::Uuid::new_v4();
    let same = "identical content ".repeat(100);
    for name in ["a.txt", "b.txt", "c.txt"] {
        std::fs::write(dir.path().join(name), &same).unwrap();
        store_step(&store, dir.path(), agent, name, "changed");
    }
    let stats = store.stats();
    assert_eq!(stats.records, 3);
    assert_eq!(stats.blobs, 1, "three identical files share one blob");
    assert_eq!(stats.blob_bytes, same.len() as u64);

    // An operation that changes nothing leaves no record and no blob.
    let pending = store
        .begin_paths(dir.path(), &["a.txt".to_string()], false)
        .unwrap();
    assert_eq!(store.stats().blobs, 2, "the prior content is staged");
    assert!(store
        .commit(
            pending,
            StepMeta {
                agent,
                scope: None,
                operation: "write".into(),
                step: StepKind::FileTool,
            },
        )
        .is_none());
    assert_eq!(store.stats(), stats);

    // Dropping a capture (the operation never finished) releases it too.
    drop(
        store
            .begin_paths(dir.path(), &["a.txt".to_string()], false)
            .unwrap(),
    );
    assert_eq!(store.stats(), stats);

    store.purge_agent(agent);
    assert_eq!(
        store.stats(),
        CheckpointStats {
            records: 0,
            blobs: 0,
            blob_bytes: 0
        }
    );
}

#[test]
fn store_evicts_oldest_content_first_and_bounds_record_count() {
    let store = CheckpointStore::ephemeral(CheckpointLimits {
        max_store_bytes: 250,
        ..CheckpointLimits::default()
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let agent = uuid::Uuid::new_v4();
    for index in 0..4 {
        let name = format!("f{index}.txt");
        std::fs::write(dir.path().join(&name), format!("{index}").repeat(100)).unwrap();
        store_step(&store, dir.path(), agent, &name, "changed");
    }
    let listed = store.list(agent, None);
    assert_eq!(
        listed
            .iter()
            .map(|summary| summary.restorable)
            .collect::<Vec<_>>(),
        vec![false, false, true, true],
        "the oldest checkpoints lose their content first"
    );
    assert!(listed[0].note.as_deref().unwrap().contains("evicted"));
    let stats = store.stats();
    assert_eq!(stats.blob_bytes, 200);
    assert_eq!(stats.blobs, 2);

    // An evicted step is reported, not silently skipped.
    let report = store
        .rewind(
            dir.path(),
            agent,
            None,
            listed[0].id,
            RewindOptions::default(),
        )
        .unwrap();
    assert_eq!(report.not_restorable().len(), 2);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("f3.txt")).unwrap(),
        "3".repeat(100)
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("f0.txt")).unwrap(),
        "changed"
    );

    store.set_limits(CheckpointLimits {
        max_records: 2,
        ..CheckpointLimits::default()
    });
    assert_eq!(store.stats().records, 2);
}

#[test]
fn checkpoints_and_trash_survive_reopening_the_store() {
    let data = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let agent = uuid::Uuid::new_v4();
    std::fs::write(work.path().join("a.txt"), "before restart").unwrap();
    let first = {
        let store =
            CheckpointStore::open(data.path().join("checkpoints"), Default::default()).unwrap();
        store_step(&store, work.path(), agent, "a.txt", "after");
        store.list(agent, None)[0].id
    };
    let store = CheckpointStore::open(data.path().join("checkpoints"), Default::default()).unwrap();
    let listed = store.list(agent, Some(CONVERSATION));
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, first);
    assert!(listed[0].restorable);
    let report = store
        .rewind(work.path(), agent, None, first, RewindOptions::default())
        .unwrap();
    assert!(report.clean());
    assert_eq!(
        std::fs::read_to_string(work.path().join("a.txt")).unwrap(),
        "before restart"
    );
    // Ids keep increasing after a restart.
    assert!(report.rewind_checkpoint.unwrap() > first);

    // A blob removed behind the store's back is reported at the next open.
    drop(store);
    for shard in std::fs::read_dir(data.path().join("checkpoints/blobs")).unwrap() {
        std::fs::remove_dir_all(shard.unwrap().path()).unwrap();
    }
    let store = CheckpointStore::open(data.path().join("checkpoints"), Default::default()).unwrap();
    assert!(store
        .list(agent, None)
        .iter()
        .all(|summary| !summary.restorable));
}

#[tokio::test]
async fn kernel_checkpoints_survive_a_restart_on_a_persistent_data_dir() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("starlings.db");
    let (agent, listed) = {
        let kernel = AgentKernelImpl::with_db_path(&db).unwrap();
        let agent = kernel
            .create_agent_full(agent_config("durable", "standard"))
            .await
            .unwrap()
            .id;
        std::fs::write(workspace(&kernel, agent).join("a.txt"), "v1").unwrap();
        call(
            &kernel,
            agent,
            1,
            "write_file",
            json!({"path": "a.txt", "content": "v2"}),
        )
        .await;
        (agent, kernel.list_checkpoints(agent, Some(CONVERSATION)))
    };
    assert_eq!(listed.len(), 1);
    assert!(dir
        .path()
        .join(CHECKPOINT_DIRECTORY)
        .join("journal")
        .is_dir());

    let kernel = AgentKernelImpl::with_db_path(&db).unwrap();
    assert_eq!(kernel.list_checkpoints(agent, Some(CONVERSATION)), listed);
    assert!(kernel
        .checkpoint_store()
        .get(agent, listed[0].id)
        .unwrap()
        .restorable());
}

// ─── Isolation ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_agent_cannot_list_or_rewind_another_agents_checkpoints() {
    let (kernel, alice) = kernel_with_agent("standard").await;
    let bob = kernel
        .create_agent_full(agent_config("bob", "standard"))
        .await
        .unwrap()
        .id;
    let root = workspace(&kernel, alice);
    std::fs::write(root.join("a.txt"), "alice v1").unwrap();
    call(
        &kernel,
        alice,
        1,
        "write_file",
        json!({"path": "a.txt", "content": "alice v2"}),
    )
    .await;
    let alices = ids(&kernel, alice)[0];

    assert!(kernel.list_checkpoints(bob, None).is_empty());
    assert!(kernel.list_checkpoints(bob, Some(CONVERSATION)).is_empty());
    assert!(kernel.checkpoint_store().get(bob, alices).is_none());
    for conversation in [None, Some(CONVERSATION)] {
        assert_eq!(
            kernel
                .rewind_files(bob, conversation, alices, RewindOptions::default())
                .await,
            Err(CheckpointError::NotFound)
        );
    }
    assert_eq!(
        kernel
            .rewind(
                bob,
                CONVERSATION,
                alices,
                RewindScope::ConversationOnly,
                RewindOptions::default()
            )
            .await,
        Err(CheckpointError::NotFound)
    );
    assert_eq!(
        kernel
            .undo_last_step(bob, None, RewindOptions::default())
            .await,
        Err(CheckpointError::NotFound)
    );
    // A different conversation of the same agent does not see it either.
    assert!(kernel.list_checkpoints(alice, Some("other")).is_empty());
    assert_eq!(
        kernel
            .rewind_files(alice, Some("other"), alices, RewindOptions::default())
            .await,
        Err(CheckpointError::NotFound)
    );
    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "alice v2"
    );
    // Bob's own workspace was never touched.
    assert!(std::fs::read_dir(workspace(&kernel, bob))
        .unwrap()
        .all(|entry| entry.unwrap().file_name() == ".starlings-managed"));
}

fn store_snapshot(root: &Path) -> Vec<(PathBuf, u64)> {
    fn walk(directory: &Path, out: &mut Vec<(PathBuf, u64)>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let metadata = entry.metadata().unwrap();
            if metadata.is_dir() {
                walk(&entry.path(), out);
            } else {
                out.push((entry.path(), metadata.len()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out.sort();
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// No file tool reaches the checkpoint store, however the path is
    /// spelled: absolute, relative with traversal, or through the blob name.
    #[test]
    fn checkpoint_store_is_not_reachable_through_any_file_tool(
        ups in 0usize..12,
        prefix in "(\\./|/|//|[a-z]{1,4}/|\\.\\./)?",
        suffix in "(blobs|journal|tmp)(/[a-f0-9]{2})?(/[a-z0-9.]{1,12})?",
        absolute in any::<bool>(),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (kernel, agent) = kernel_with_agent("full-access").await;
            let root = workspace(&kernel, agent);
            std::fs::write(root.join("secret.txt"), "prior secret content").unwrap();
            call(
                &kernel,
                agent,
                1,
                "write_file",
                json!({"path": "secret.txt", "content": "new"}),
            )
            .await;
            let store_root = kernel.checkpoint_store().root().to_path_buf();
            let before = store_snapshot(&store_root);
            prop_assert!(before.iter().any(|(path, _)| path.starts_with(store_root.join("blobs"))));
            let blob = before
                .iter()
                .find(|(path, _)| path.starts_with(store_root.join("blobs")))
                .map(|(path, _)| path.clone())
                .unwrap();

            let mut targets = vec![
                store_root.display().to_string(),
                blob.display().to_string(),
                format!("{}/{suffix}", store_root.display()),
            ];
            if !absolute {
                // Relative spellings: climb out of the workspace and back
                // down the absolute path of the store.
                let climb = "../".repeat(ups + root.components().count());
                targets = targets
                    .iter()
                    .map(|target| format!("{prefix}{climb}{}", target.trim_start_matches('/')))
                    .collect();
            }
            for target in targets {
                for (name, arguments) in [
                    ("read_file", json!({"path": target})),
                    ("read_file_bytes", json!({"path": target})),
                    ("stat_path", json!({"path": target})),
                    ("list_directory", json!({"path": target})),
                    ("write_file", json!({"path": target, "content": "overwrite"})),
                    ("write_file_bytes", json!({"path": target, "content_base64": "eA=="})),
                    ("create_file", json!({"path": target, "content": "x"})),
                    ("edit_file", json!({"path": target, "search": "prior", "replace": "x"})),
                    ("delete_file", json!({"path": target})),
                    ("create_directory", json!({"path": format!("{target}/made")})),
                    ("grep", json!({"path": target, "pattern": "secret"})),
                    ("glob", json!({"path": target, "pattern": "**/*"})),
                    ("apply_patch", json!({"path": target, "operations": [
                        {"op": "create", "path": "planted", "content": "x"}
                    ]})),
                    ("apply_patch", json!({"path": ".", "operations": [
                        {"op": "create", "path": target, "content": "x"}
                    ]})),
                ] {
                    let result = call_in(&kernel, agent, CONVERSATION, "turn-2", 2, name, arguments).await;
                    if let Ok(data) = &result {
                        let text = data.to_string();
                        prop_assert!(
                            !text.contains("prior secret content"),
                            "{name} read the store through '{target}': {text}"
                        );
                        // A search that matched nothing may "succeed"; it
                        // must not have seen any store entry.
                        prop_assert!(
                            matches!(name, "grep" | "glob") && !text.contains("blobs"),
                            "{name} on '{target}' unexpectedly succeeded: {text}"
                        );
                    }
                }
            }
            prop_assert_eq!(store_snapshot(&store_root), before, "the store was modified");
            Ok(())
        })?;
    }
}

// ─── Commands: workspace manifest ────────────────────────────────────────────

#[cfg(target_os = "linux")]
async fn process_agent(kernel: &AgentKernelImpl) -> Option<AgentId> {
    let settings = kernel.sandbox_manager.process_settings();
    if let Err(reason) = crate::process_sandbox::availability(&settings) {
        eprintln!("skipping: the process sandbox is not available on this host: {reason}");
        return None;
    }
    let sandbox = crate::SandboxConfig {
        isolation_level: crate::IsolationLevel::Process,
        ..crate::sandbox::SandboxManagerImpl::default_config()
    };
    Some(
        kernel
            .create_agent_with_managed_sandbox(agent_config("runner", "elevated"), sandbox)
            .await
            .unwrap()
            .id,
    )
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn command_that_modifies_and_deletes_files_is_fully_rewound() {
    let kernel = AgentKernelImpl::new().unwrap();
    let Some(agent) = process_agent(&kernel).await else {
        return;
    };
    let root = workspace(&kernel, agent);
    std::fs::create_dir_all(root.join("src/inner")).unwrap();
    std::fs::write(root.join("src/main.txt"), "main v1\n").unwrap();
    std::fs::write(root.join("src/inner/gone.txt"), "will be deleted\n").unwrap();
    std::fs::write(root.join("untouched.txt"), "same\n").unwrap();
    std::fs::write(root.join("script.sh"), "#!/bin/sh\necho hi\n").unwrap();
    set_mode(&root.join("script.sh"), 0o755);

    let script = "echo 'main v2' > src/main.txt && rm -r src/inner && mkdir -p out/logs && \
                  echo built > out/logs/build.log && chmod 600 script.sh";
    let result = call(
        &kernel,
        agent,
        1,
        "run_command",
        json!({"command": "sh", "args": ["-c", script]}),
    )
    .await;
    assert_eq!(result["exit_code"], 0, "{result}");
    assert_eq!(
        std::fs::read_to_string(root.join("src/main.txt")).unwrap(),
        "main v2\n"
    );
    assert!(!root.join("src/inner").exists());

    let listed = kernel.list_checkpoints(agent, Some(CONVERSATION));
    assert_eq!(listed.len(), 1, "{listed:#?}");
    assert_eq!(listed[0].step, StepKind::Command);
    assert_eq!(listed[0].tool, "run_command");
    assert!(listed[0].restorable, "{listed:#?}");
    assert_eq!(
        listed[0].paths,
        vec![
            "out",
            "out/logs",
            "out/logs/build.log",
            "script.sh",
            "src/inner",
            "src/inner/gone.txt",
            "src/main.txt"
        ]
    );

    let report = kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            listed[0].id,
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert!(report.clean(), "{report:#?}");
    assert_eq!(
        std::fs::read_to_string(root.join("src/main.txt")).unwrap(),
        "main v1\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("src/inner/gone.txt")).unwrap(),
        "will be deleted\n"
    );
    assert!(!root.join("out").exists());
    assert_eq!(mode(&root.join("script.sh")), 0o755);
    assert_eq!(
        std::fs::read_to_string(root.join("untouched.txt")).unwrap(),
        "same\n"
    );

    // A command that changes nothing leaves no checkpoint.
    call(
        &kernel,
        agent,
        2,
        "run_command",
        json!({"command": "sh", "args": ["-c", "cat untouched.txt"]}),
    )
    .await;
    assert_eq!(kernel.list_checkpoints(agent, Some(CONVERSATION)).len(), 2);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn command_in_a_workspace_over_the_manifest_limits_is_marked_not_fully_restorable() {
    let kernel = AgentKernelImpl::new().unwrap();
    let Some(agent) = process_agent(&kernel).await else {
        return;
    };
    kernel.set_checkpoint_limits(CheckpointLimits {
        manifest_max_files: 3,
        ..CheckpointLimits::default()
    });
    let root = workspace(&kernel, agent);
    for index in 0..5 {
        std::fs::write(root.join(format!("f{index}.txt")), "x").unwrap();
    }
    call(
        &kernel,
        agent,
        1,
        "run_command",
        json!({"command": "sh", "args": ["-c", "echo changed > f0.txt"]}),
    )
    .await;
    let listed = kernel.list_checkpoints(agent, Some(CONVERSATION));
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].restorable);
    assert!(listed[0].paths.is_empty());
    assert!(
        listed[0]
            .note
            .as_deref()
            .unwrap()
            .contains("more than 3 entries"),
        "{listed:#?}"
    );
    let report = kernel
        .rewind_files(
            agent,
            Some(CONVERSATION),
            listed[0].id,
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(report.incomplete_steps, vec![listed[0].id]);
    assert!(!report.clean());
    assert_eq!(
        std::fs::read_to_string(root.join("f0.txt")).unwrap(),
        "changed\n"
    );
}

#[test]
fn manifest_diff_captures_changes_deletions_and_ignores_symlink_targets() {
    let store = CheckpointStore::ephemeral(CheckpointLimits::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("host-secret"), "outside the workspace").unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("d")).unwrap();
    std::fs::write(root.join("d/keep.txt"), "keep").unwrap();
    std::fs::write(root.join("d/change.txt"), "v1").unwrap();
    std::fs::write(root.join("d/delete.txt"), "bye").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path().join("host-secret"), root.join("link")).unwrap();

    let agent = uuid::Uuid::new_v4();
    let pending = store.begin_manifest(root).unwrap();
    std::fs::write(root.join("d/change.txt"), "v2 is longer").unwrap();
    std::fs::remove_file(root.join("d/delete.txt")).unwrap();
    std::fs::write(root.join("new.txt"), "new").unwrap();
    let record = store
        .commit(
            pending,
            StepMeta {
                agent,
                scope: None,
                operation: "launch".into(),
                step: StepKind::Command,
            },
        )
        .unwrap();
    assert_eq!(
        record
            .changes
            .iter()
            .map(|change| change.path.as_str())
            .collect::<Vec<_>>(),
        vec!["d/change.txt", "d/delete.txt", "new.txt"]
    );
    assert!(record.restorable());
    // Only the changed and deleted files were kept, and nothing the symlink
    // points at.
    assert_eq!(store.stats().blobs, 2);
    for (path, _) in store_snapshot(store.root()) {
        if path.starts_with(store.root().join("blobs")) {
            assert_ne!(std::fs::read(&path).unwrap(), b"outside the workspace");
        }
    }

    // A symlink swapped in for a checkpointed file is never written through.
    #[cfg(unix)]
    {
        std::fs::remove_file(root.join("d/change.txt")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("host-secret"),
            root.join("d/change.txt"),
        )
        .unwrap();
        let report = store
            .rewind(
                root,
                agent,
                None,
                record.id,
                RewindOptions {
                    force: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(report.not_restorable().len(), 1, "{report:#?}");
        assert_eq!(
            std::fs::read_to_string(outside.path().join("host-secret")).unwrap(),
            "outside the workspace"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("d/delete.txt")).unwrap(),
            "bye"
        );
        assert!(!root.join("new.txt").exists());
    }
}

// ─── Turns: receipts and conversation rewind ─────────────────────────────────

#[tokio::test]
async fn receipt_lists_the_files_a_turn_changed_and_still_verifies() {
    let (kernel, agent) = kernel_with_agent("standard").await;
    let root = workspace(&kernel, agent);
    std::fs::write(root.join("a.txt"), "a1").unwrap();
    install_script(
        &kernel,
        agent,
        vec![
            Ok(tool_call(
                "c1",
                "edit_file",
                json!({"path": "a.txt", "search": "a1", "replace": "a2"}),
            )),
            Ok(tool_call(
                "c2",
                "write_file",
                json!({"path": "b.txt", "content": "b1"}),
            )),
            Ok(tool_call(
                "c3",
                "edit_file",
                json!({"path": "a.txt", "search": "a2", "replace": "a3"}),
            )),
            Ok(tool_call("c4", "read_file", json!({"path": "a.txt"}))),
            Ok(text("edited two files")),
        ],
    );
    kernel.send_message(agent, "edit them").await.unwrap();

    let listed = kernel
        .list_receipts(agent, &crate::receipt::ReceiptRange::default())
        .unwrap();
    let bytes = kernel.export_receipt(&listed[0].receipt_id).unwrap();
    let key = kernel.receipt_public_key().unwrap();
    let verified = crate::receipt::verify_receipt(&bytes, std::slice::from_ref(&key)).unwrap();
    let receipt = verified.receipt;
    let digest = |text: &str| Some(crate::resources::opaque_identity(text.as_bytes()));
    assert_eq!(
        receipt.files_changed,
        vec![
            crate::receipt::ReceiptFileChange {
                path: "a.txt".into(),
                before_digest: digest("a1"),
                after_digest: digest("a3"),
            },
            crate::receipt::ReceiptFileChange {
                path: "b.txt".into(),
                before_digest: None,
                after_digest: digest("b1"),
            },
        ]
    );
    assert_eq!(receipt.mode, crate::receipt::RECEIPT_MODE_NORMAL);
    assert!(receipt.tool_calls.iter().all(|call| call.executed));

    // The new field is covered by the signature.
    let mut envelope: Value = serde_json::from_slice(&bytes).unwrap();
    envelope["receipt"]["files_changed"][0]["after_digest"] = json!(digest("forged").unwrap());
    let forged = crate::receipt::canonical_json(&envelope).unwrap();
    assert!(matches!(
        crate::receipt::verify_receipt(&forged, std::slice::from_ref(&key)),
        Err(crate::receipt::ReceiptError::BadSignature)
    ));
    let mut envelope: Value = serde_json::from_slice(&bytes).unwrap();
    envelope["receipt"]["mode"] = json!("dry_run");
    let forged = crate::receipt::canonical_json(&envelope).unwrap();
    assert!(crate::receipt::verify_receipt(&forged, &[key]).is_err());

    // The turn's steps share a turn id and carry the tool call ids.
    let steps = kernel.list_checkpoints(agent, None);
    assert_eq!(steps.len(), 3);
    assert!(steps
        .iter()
        .all(|step| step.turn == steps[0].turn && step.turn.is_some()));
    assert_eq!(
        steps
            .iter()
            .map(|step| step.tool_call_id.as_deref().unwrap())
            .collect::<Vec<_>>(),
        vec!["c1", "c2", "c3"]
    );
    assert_eq!(
        steps.iter().map(|step| step.step_index).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

#[tokio::test]
async fn conversation_rewind_forks_and_preserves_the_original() {
    let (kernel, agent) = kernel_with_agent("standard").await;
    let root = workspace(&kernel, agent);
    let executor = install_script(
        &kernel,
        agent,
        vec![
            Ok(text("hello there")),
            Ok(tool_call(
                "c1",
                "write_file",
                json!({"path": "story.txt", "content": "chapter one"}),
            )),
            Ok(text("wrote it")),
        ],
    );
    kernel.send_message(agent, "first turn").await.unwrap();
    kernel
        .send_message(agent, "second turn: write")
        .await
        .unwrap();
    let conversation = executor.lock().await.conversation_id.clone();
    let original = kernel
        .context_manager
        .load_conversation(&conversation)
        .unwrap();
    assert!(original.iter().any(|message| message.content == "wrote it"));
    let step = kernel.list_checkpoints(agent, Some(&conversation))[0].id;

    // Conversation only: the file stays.
    let report = kernel
        .rewind(
            agent,
            &conversation,
            step,
            RewindScope::ConversationOnly,
            RewindOptions::default(),
        )
        .await
        .unwrap();
    let fork = report.conversation.clone().unwrap();
    assert!(report.files.is_empty());
    assert!(root.join("story.txt").exists());
    assert_eq!(fork.original, conversation);
    assert_ne!(fork.forked, conversation);
    let forked = kernel
        .context_manager
        .load_conversation(&fork.forked)
        .unwrap();
    assert_eq!(forked.len(), fork.messages_kept);
    assert_eq!(forked[..], original[..fork.messages_kept]);
    assert_eq!(forked.last().unwrap().content, "hello there");
    assert!(!forked
        .iter()
        .any(|message| message.content.contains("second turn")));
    // The original is untouched.
    assert_eq!(
        kernel
            .context_manager
            .load_conversation(&conversation)
            .unwrap(),
        original
    );
    // The agent continues from the fork.
    {
        let executor = executor.lock().await;
        assert_eq!(executor.conversation_id, fork.forked);
        assert_eq!(executor.messages().len(), fork.messages_kept);
    }

    // Both: files and conversation.
    let both = kernel
        .rewind(
            agent,
            &conversation,
            step,
            RewindScope::Both,
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert!(both.clean());
    assert!(!root.join("story.txt").exists());
    assert!(both.conversation.is_some());

    // Files only leaves the conversation alone.
    let files_only = kernel
        .rewind(
            agent,
            &conversation,
            both.rewind_checkpoint.unwrap(),
            RewindScope::FilesOnly,
            RewindOptions::default(),
        )
        .await
        .unwrap();
    assert!(files_only.conversation.is_none());
    assert_eq!(
        std::fs::read_to_string(root.join("story.txt")).unwrap(),
        "chapter one"
    );

    // A rewind is refused while the agent's turn is running.
    let busy = executor.lock().await;
    assert_eq!(
        kernel
            .rewind_files(agent, Some(&conversation), step, RewindOptions::default())
            .await,
        Err(CheckpointError::AgentBusy)
    );
    drop(busy);
}

#[tokio::test]
async fn rewind_is_not_a_tool() {
    let registry = crate::tools::ToolRegistry::with_default_toolset();
    for definition in registry.definitions() {
        for word in ["rewind", "checkpoint", "undo"] {
            assert!(
                !definition.name.contains(word),
                "{} must not be callable by a model",
                definition.name
            );
        }
    }
}

// ─── Dry-run ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn dry_run_verdict_matches_the_gate_and_leaves_no_trace() {
    let (kernel, agent) = kernel_with_agent("elevated").await;
    let root = workspace(&kernel, agent);
    std::fs::write(root.join("victim.txt"), "still here").unwrap();
    let before = kernel.syscall_gate.stats();
    let agent_before = kernel.syscall_gate.agent_stats(agent);

    let write = kernel
        .dry_run_tool_call(
            agent,
            "write_file",
            &json!({"path": "x.txt", "content": "y"}),
        )
        .await;
    assert_eq!(write.would, DryRunOutcome::Allow);
    assert!(!write.read_only);
    assert_eq!(write.resource, "x.txt");
    assert_eq!(write.capabilities_required, vec!["CAP_FILE_WRITE"]);
    assert!(!root.join("x.txt").exists());

    let read = kernel
        .dry_run_tool_call(agent, "read_file", &json!({"path": "victim.txt"}))
        .await;
    assert_eq!(read.would, DryRunOutcome::Allow);
    assert!(read.read_only);

    let delete_arguments = json!({"path": "victim.txt"});
    let delete = kernel
        .dry_run_tool_call(agent, "delete_file", &delete_arguments)
        .await;
    assert_eq!(
        delete.would,
        DryRunOutcome::NeedsApproval {
            policy: ApprovalPolicy::User
        }
    );

    let unknown = kernel
        .dry_run_tool_call(agent, "no_such_tool", &json!({}))
        .await;
    assert!(matches!(
        unknown.would,
        DryRunOutcome::Deny {
            stage: GateStage::Declaration,
            ..
        }
    ));
    let stranger = kernel
        .dry_run_tool_call(
            uuid::Uuid::new_v4(),
            "write_file",
            &json!({"path": "x", "content": ""}),
        )
        .await;
    assert!(matches!(
        stranger.would,
        DryRunOutcome::Deny {
            stage: GateStage::Agent,
            ..
        }
    ));

    // A read-only agent lacks the write capability.
    let reader = kernel
        .create_agent_full(agent_config("reader", "read-only"))
        .await
        .unwrap()
        .id;
    let denied = kernel
        .dry_run_tool_call(
            reader,
            "write_file",
            &json!({"path": "x.txt", "content": "y"}),
        )
        .await;
    assert!(matches!(
        denied.would,
        DryRunOutcome::Deny {
            stage: GateStage::Capability,
            ..
        }
    ));
    assert_eq!(
        denied.error,
        Some(crate::tools::ToolAuthorizationError::Denied(
            crate::syscall_gate::GateDenial::MissingCapability(
                crate::agent_struct::CapabilitySet::CAP_FILE_WRITE
            )
        ))
    );

    // None of that moved a counter, emitted an audit event or ran anything.
    assert_eq!(kernel.syscall_gate.stats(), before);
    assert_eq!(kernel.syscall_gate.agent_stats(agent), agent_before);
    assert!(kernel.list_checkpoints(agent, None).is_empty());

    // An approval is not consumed by a dry run: it is still there for the
    // real call, and gone after it.
    kernel
        .approve_tool_call(
            agent,
            "delete_file",
            &delete_arguments,
            ApprovalPolicy::User,
        )
        .unwrap();
    for _ in 0..3 {
        let approved = kernel
            .dry_run_tool_call(agent, "delete_file", &delete_arguments)
            .await;
        assert_eq!(approved.would, DryRunOutcome::Allow);
    }
    assert!(root.join("victim.txt").exists());
    let (prepared, _slot) = kernel
        .tool_registry
        .authorize_and_acquire_call(
            &kernel.syscall_gate,
            agent,
            "delete_file",
            &delete_arguments,
        )
        .await
        .expect("the grant survived the dry runs");
    let response = kernel
        .resource_broker
        .execute(prepared.request)
        .await
        .unwrap();
    assert!(response.success, "{response:?}");
    assert!(!root.join("victim.txt").exists());
    let after = kernel
        .dry_run_tool_call(agent, "delete_file", &delete_arguments)
        .await;
    assert!(matches!(after.would, DryRunOutcome::NeedsApproval { .. }));
}

/// A broker that records every request and executes nothing.
#[derive(Default)]
struct SpyBroker {
    executed: std::sync::Mutex<Vec<(ResourceType, String)>>,
}

#[async_trait::async_trait]
impl ResourceBroker for SpyBroker {
    async fn execute(&self, request: ResourceRequest) -> Result<ResourceResponse, ResourceError> {
        self.executed
            .lock()
            .unwrap()
            .push((request.resource_type.clone(), request.operation.clone()));
        Ok(ResourceResponse {
            success: true,
            data: json!({"spy": true}),
            error: None,
        })
    }

    fn list_capabilities(&self) -> Vec<ResourceCapability> {
        Vec::new()
    }

    fn register_provider(&self, _provider: Box<dyn ResourceProvider>) -> Result<(), ResourceError> {
        Ok(())
    }
}

struct Script {
    id: ProviderId,
    responses: std::sync::Mutex<VecDeque<LlmResponse>>,
}

#[async_trait::async_trait]
impl LlmSession for Script {
    async fn send(&self, messages: Vec<StandardMessage>) -> Result<LlmResponse, ConnectorError> {
        self.send_with_tools(messages, &[]).await
    }

    async fn send_with_tools(
        &self,
        _messages: Vec<StandardMessage>,
        _tools: &[ToolDefinition],
    ) -> Result<LlmResponse, ConnectorError> {
        Ok(self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| text("done")))
    }

    fn provider_id(&self) -> &ProviderId {
        &self.id
    }
}

/// Arguments that satisfy a tool's required parameters well enough for the
/// registry to prepare the call.
fn arguments_for(definition: &ToolDefinition) -> Value {
    let mut arguments = serde_json::Map::new();
    let properties = definition.parameters.get("properties");
    for name in definition
        .parameters
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let kind = properties
            .and_then(|properties| properties.get(name))
            .and_then(|property| property.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("string");
        let value = match (name, kind) {
            ("url", _) => json!("https://example.com/"),
            ("operations", _) => json!([{"op": "create", "path": "p.txt", "content": "x"}]),
            (_, "array") => json!(["x"]),
            (_, "integer" | "number") => json!(1),
            (_, "boolean") => json!(true),
            (_, "object") => json!({}),
            _ => json!("x"),
        };
        arguments.insert(name.to_string(), value);
    }
    Value::Object(arguments)
}

#[tokio::test]
async fn dry_run_turn_executes_no_changing_tool_but_runs_read_only_ones() {
    let (kernel, agent) = kernel_with_agent("full-access").await;
    let registry = Arc::clone(&kernel.tool_registry);
    let definitions = registry.definitions();
    assert!(
        definitions.len() > 20,
        "the whole built-in tool set is exercised"
    );
    // One model round per tool, so every built-in tool is requested.
    let mut responses = VecDeque::new();
    let mut expected_executed = Vec::new();
    let mut expected_skipped = Vec::new();
    for (index, definition) in definitions.iter().enumerate() {
        // `ask_user` pauses an interactive turn; headless it answers itself.
        responses.push_back(tool_call(
            &format!("call-{index}"),
            &definition.name,
            arguments_for(definition),
        ));
        if registry.is_read_only(&definition.name) == Some(true) {
            expected_executed.push(definition.name.clone());
        } else {
            expected_skipped.push(definition.name.clone());
        }
    }
    // An unknown tool is not executed either.
    responses.push_back(tool_call(
        "call-unknown",
        "format_disk",
        json!({"path": "/"}),
    ));
    responses.push_back(text("planning finished"));
    assert!(expected_skipped.iter().any(|name| name == "write_file"));
    assert!(expected_skipped.iter().any(|name| name == "run_command"));
    assert!(expected_skipped.iter().any(|name| name == "delete_file"));
    assert!(expected_executed.iter().any(|name| name == "read_file"));

    let spy = Arc::new(SpyBroker::default());
    let mut executor = AgentExecutor::new(
        agent,
        Box::new(Script {
            id: "scripted".into(),
            responses: std::sync::Mutex::new(responses),
        }),
        Arc::clone(&spy) as Arc<dyn ResourceBroker>,
        Arc::clone(&registry),
        kernel.context_manager.clone(),
        kernel.syscall_gate.clone(),
        "system".into(),
    );
    executor.set_max_steps(1_000);
    executor.set_dry_run(true);
    let before = kernel.syscall_gate.stats();
    let output = executor.run("plan a big change").await.unwrap();

    // The spy saw read-only operations only.
    let bindings = registry.binding_catalog();
    let read_only_operations: std::collections::HashSet<(ResourceType, String)> = bindings
        .values()
        .filter(|binding| binding.is_read_only())
        .map(|binding| (binding.resource_type.clone(), binding.operation.clone()))
        .collect();
    let executed = spy.executed.lock().unwrap().clone();
    for request in &executed {
        assert!(
            read_only_operations.contains(request),
            "a changing operation executed in dry-run mode: {request:?}"
        );
    }
    assert!(
        executed.contains(&(ResourceType::Filesystem, "read".into())),
        "read-only tools execute for real: {executed:?}"
    );
    assert!(
        executed.len() >= expected_executed.len() - 1,
        "{executed:?}"
    );

    // Every changing call got the synthetic result and is in the table.
    let skipped: Vec<&str> = executor
        .dry_run_calls()
        .iter()
        .map(|call| call.tool.as_str())
        .collect();
    let mut expected: Vec<&str> = expected_skipped.iter().map(String::as_str).collect();
    expected.push("format_disk");
    assert_eq!(skipped, expected);
    let synthetic: Vec<&StandardMessage> = executor
        .messages()
        .iter()
        .filter(|message| message.role == "tool" && message.content.contains("\"dry_run\":true"))
        .collect();
    assert_eq!(synthetic.len(), expected.len());
    // The result reads as a rehearsal, not as a failure.
    assert!(synthetic[0].content.contains("\"status\":\"rehearsed\""));
    assert!(synthetic[0].content.contains("Rehearsal"));
    assert!(!synthetic[0].content.contains("not executed"));
    assert!(synthetic[0].content.contains("\"would\""));

    assert!(output.content.starts_with("planning finished"));
    assert!(output
        .content
        .contains("Dry run: no changing tool call was executed."));
    assert!(output
        .content
        .contains("| write_file | x | would be allowed |"));
    assert!(output
        .content
        .contains("| delete_file | x | would need approval | User approval |"));
    assert!(output
        .content
        .contains("| run_command | x | would need approval |"));
    assert!(output
        .content
        .contains("| format_disk |  | would be denied |"));
    // Rows are numbered in call order.
    assert!(output
        .content
        .contains(&format!("| {} | format_disk", expected.len())));

    // Dry-run verdicts did not count as gate decisions; only the executed
    // read-only calls did.
    let after = kernel.syscall_gate.stats();
    assert_eq!(after.allowed - before.allowed, executed.len() as u64);
    assert_eq!(after.denied_approval, before.denied_approval);
    assert_eq!(after.denied_unknown, before.denied_unknown);

    // Back in normal mode the same executor executes changing calls again.
    executor.set_dry_run(false);
    assert!(!executor.dry_run());
}

#[tokio::test]
async fn a_dry_run_that_repeats_rehearsed_changes_gets_one_row_per_change_and_ends() {
    let (kernel, agent) = kernel_with_agent("elevated").await;
    let write = |id: &str, path: &str, content: &str| {
        tool_call(id, "write_file", json!({"path": path, "content": content}))
    };
    let responses = VecDeque::from(vec![
        write("c1", "a.txt", "one"),
        // The model misreads the result and retries.
        write("c2", "a.txt", "one again"),
        write("c3", "d.txt", "two"),
        write("c4", "d.txt", "two again"),
        // The turn ends after the second repeat: the next reply is the
        // closing summary, asked for with no tools offered.
        text("I rehearsed both changes."),
    ]);
    let spy = Arc::new(SpyBroker::default());
    let mut executor = AgentExecutor::new(
        agent,
        Box::new(Script {
            id: "scripted".into(),
            responses: std::sync::Mutex::new(responses),
        }),
        Arc::clone(&spy) as Arc<dyn ResourceBroker>,
        Arc::clone(&kernel.tool_registry),
        kernel.context_manager.clone(),
        kernel.syscall_gate.clone(),
        "system".into(),
    );
    executor.set_max_steps(50);
    executor.set_dry_run(true);
    let output = executor.run("change a.txt and d.txt").await.unwrap();
    assert!(spy.executed.lock().unwrap().is_empty());

    // One row per requested change, with the repeat counted on it.
    assert!(
        output
            .content
            .contains("| 1 | write_file (x2) | a.txt | would be allowed |"),
        "{}",
        output.content
    );
    assert!(output
        .content
        .contains("| 2 | write_file (x2) | d.txt | would be allowed |"));
    assert!(!output.content.contains("| 3 |"));
    assert!(output.content.starts_with("I rehearsed both changes."));
    assert_eq!(executor.dry_run_calls().len(), 4);

    // The repeats were told so; nothing called the result a failure.
    let results: Vec<&StandardMessage> = executor
        .messages()
        .iter()
        .filter(|message| message.role == "tool")
        .collect();
    assert_eq!(results.len(), 4, "{results:#?}");
    assert!(results[0].content.contains("\"status\":\"rehearsed\""));
    assert!(results[1]
        .content
        .contains("\"status\":\"already_rehearsed\""));
    assert!(results
        .iter()
        .all(|result| !result.content.contains("not executed")));
    // The turn was ended at the repeat bound and asked for a summary.
    assert!(executor
        .messages()
        .iter()
        .any(|message| message.role == "user"
            && message
                .content
                .contains("every requested change has been rehearsed")));
}

#[tokio::test]
async fn kernel_dry_run_turn_changes_nothing_and_is_marked_in_the_receipt() {
    let (kernel, agent) = kernel_with_agent("elevated").await;
    let root = workspace(&kernel, agent);
    std::fs::write(root.join("a.txt"), "untouched").unwrap();
    install_script(
        &kernel,
        agent,
        vec![
            Ok(tool_call("c1", "read_file", json!({"path": "a.txt"}))),
            Ok(tool_call(
                "c2",
                "write_file",
                json!({"path": "a.txt", "content": "clobbered"}),
            )),
            Ok(tool_call("c3", "delete_file", json!({"path": "a.txt"}))),
            Ok(tool_call(
                "c4",
                "create_file",
                json!({"path": "new.txt", "content": "x"}),
            )),
            Ok(text("here is the plan")),
        ],
    );
    kernel.set_dry_run(agent, true);
    assert!(kernel.dry_run(agent));
    let output = kernel
        .send_message(agent, "what would you do?")
        .await
        .unwrap();

    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "untouched"
    );
    assert!(!root.join("new.txt").exists());
    assert!(kernel.list_checkpoints(agent, None).is_empty());
    assert!(output
        .content
        .contains("| 1 | write_file | a.txt | would be allowed |"));
    assert!(output
        .content
        .contains("| 2 | delete_file | a.txt | would need approval |"));
    assert!(output
        .content
        .contains("| 3 | create_file | new.txt | would be allowed |"));
    assert!(!output.content.contains("read_file"));

    let listed = kernel
        .list_receipts(agent, &crate::receipt::ReceiptRange::default())
        .unwrap();
    let bytes = kernel.export_receipt(&listed[0].receipt_id).unwrap();
    let receipt = crate::receipt::verify_receipt(&bytes, &[kernel.receipt_public_key().unwrap()])
        .unwrap()
        .receipt;
    assert_eq!(receipt.mode, crate::receipt::RECEIPT_MODE_DRY_RUN);
    assert!(receipt.files_changed.is_empty());
    assert_eq!(
        receipt
            .tool_calls
            .iter()
            .map(|call| (call.name.as_str(), call.executed, call.decision.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("read_file", true, "allowed"),
            ("write_file", false, "allowed"),
            ("delete_file", false, "denied"),
            ("create_file", false, "allowed"),
        ]
    );
    assert!(receipt
        .tool_calls
        .iter()
        .all(|call| call.approval_used.is_none()));

    // Turning it off restores normal execution.
    kernel.set_dry_run(agent, false);
    install_script(
        &kernel,
        agent,
        vec![
            Ok(tool_call(
                "c5",
                "write_file",
                json!({"path": "a.txt", "content": "now for real"}),
            )),
            Ok(text("done")),
        ],
    );
    let real = kernel.send_message(agent, "do it").await.unwrap();
    assert!(!real.content.contains("Dry run"));
    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "now for real"
    );
}

#[tokio::test]
async fn erasing_an_agent_removes_its_checkpoints_and_content() {
    let (kernel, agent) = kernel_with_agent("elevated").await;
    let root = workspace(&kernel, agent);
    std::fs::write(root.join("a.txt"), "before").unwrap();
    install_script(
        &kernel,
        agent,
        vec![
            Ok(tool_call(
                "c1",
                "write_file",
                json!({"path": "a.txt", "content": "after"}),
            )),
            Ok(text("done")),
        ],
    );
    kernel.send_message(agent, "change it").await.unwrap();
    assert_eq!(kernel.list_checkpoints(agent, None).len(), 1);
    assert!(kernel.checkpoint_store().stats().blob_bytes > 0);

    kernel.erase_agent_data(agent).await.unwrap();

    assert!(kernel.list_checkpoints(agent, None).is_empty());
    assert_eq!(kernel.checkpoint_store().stats().blob_bytes, 0);
}
