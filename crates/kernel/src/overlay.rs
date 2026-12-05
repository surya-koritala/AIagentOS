//! Private workspaces for write-capable sub-agents.
//!
//! Linux analogue: an overlay mount in a private mount namespace. The
//! parent's workspace is the lower layer; the child writes only to its own
//! upper layer (a private copy), and what it changed is read back as a diff
//! of the upper layer against the lower one, never merged by the kernel.
//!
//! The copy lives in the sandbox manager's private managed-workspace root,
//! outside the parent's workspace, so the existing managed-workspace
//! lifecycle removes it when the child is killed or erased, when the kernel
//! shuts down, and (for a workspace whose agent no longer exists) at
//! start-up. The changes are returned as an `apply_patch` envelope that the
//! parent applies, if it wants them, through the normal gated tool path.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Largest workspace copied for a sub-agent when its sandbox has no smaller
/// disk budget, in bytes.
pub const MAX_FORK_BYTES: u64 = 256 * 1024 * 1024;
/// Most entries (files and directories) copied for a sub-agent.
pub const MAX_FORK_ENTRIES: u64 = 50_000;
/// Largest patch text returned for one sub-agent, in bytes. Files beyond it
/// are listed without content.
pub const MAX_PATCH_BYTES: usize = 4 * 1024 * 1024;

/// Root-level names never copied into or reported from a fork: the sandbox
/// manager's ownership markers.
const SKIPPED_ROOT_NAMES: &[&str] = &[".starlings-managed", ".aiagentos-managed"];
/// Root-level directories copied (so the child can use them) but never
/// reported as changes.
const UNREPORTED_ROOT_DIRS: &[&str] = &[".git"];

/// How a file differs between the child's copy and the parent's workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChangeKind {
    /// The child created it.
    Created,
    /// The child changed it.
    Modified,
    /// The child deleted it.
    Deleted,
}

/// One changed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkFileChange {
    /// Workspace-relative path with `/` separators.
    pub path: String,
    /// What happened to it.
    pub change: FileChangeKind,
    /// `sha256:<hex>` of the content when the child was spawned.
    pub before_digest: Option<String>,
    /// `sha256:<hex>` of the child's content now.
    pub after_digest: Option<String>,
    /// The parent's copy changed since the child was spawned, so the change
    /// is not in the patch; resolve it by hand.
    pub conflict: bool,
    /// Why the change is not in the patch, when it is not (binary content,
    /// a conflict, a deletion, the patch size bound).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_in_patch: Option<String>,
}

/// What a sub-agent changed in its private workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceChanges {
    /// Every changed file, sorted by path.
    pub files: Vec<ForkFileChange>,
    /// An `apply_patch` envelope (`{"path": ".", "operations": [...]}`) with
    /// the creations and modifications that can be applied as they are, or
    /// `None` when there are none. Nothing has been applied: the parent
    /// applies it, if it chooses, with the gated `apply_patch` tool.
    pub patch: Option<serde_json::Value>,
}

impl WorkspaceChanges {
    /// Whether the child changed nothing.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// The record of one fork: where it came from and what the parent's files
/// were when it was made.
#[derive(Debug, Clone)]
pub struct WorkspaceFork {
    /// The agent whose workspace was copied.
    pub parent: crate::AgentId,
    /// The parent's workspace.
    pub source: PathBuf,
    /// The child's private copy.
    pub target: PathBuf,
    baseline: BTreeMap<String, String>,
}

/// Bounds of one copy.
#[derive(Debug, Clone, Copy)]
struct Budget {
    entries: u64,
    bytes: u64,
}

fn too_large(limit_bytes: u64) -> std::io::Error {
    std::io::Error::other(format!(
        "the workspace is too large to copy for a sub-agent (limit {limit_bytes} bytes and {MAX_FORK_ENTRIES} entries); give the sub-agent a read-only task or a smaller workspace"
    ))
}

fn relative(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn digest(bytes: &[u8]) -> String {
    crate::resources::opaque_identity(bytes)
}

/// Copy `source` into the empty directory `target`, recording the digest of
/// every regular file. Symbolic links are not copied (they could point out
/// of the workspace, and creating them needs privileges on Windows).
fn copy_tree(
    source: &Path,
    target: &Path,
    relative_dir: &Path,
    budget: &mut Budget,
    limit_bytes: u64,
    baseline: &mut BTreeMap<String, String>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(source.join(relative_dir))? {
        let entry = entry?;
        let name = entry.file_name();
        if relative_dir.as_os_str().is_empty()
            && SKIPPED_ROOT_NAMES.iter().any(|skip| name == *skip)
        {
            continue;
        }
        budget.entries = budget
            .entries
            .checked_sub(1)
            .ok_or_else(|| too_large(limit_bytes))?;
        let path = relative_dir.join(&name);
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            std::fs::create_dir(target.join(&path))?;
            copy_tree(source, target, &path, budget, limit_bytes, baseline)?;
        } else if file_type.is_file() {
            let bytes = std::fs::read(source.join(&path))?;
            budget.bytes = budget
                .bytes
                .checked_sub(bytes.len() as u64)
                .ok_or_else(|| too_large(limit_bytes))?;
            std::fs::write(target.join(&path), &bytes)?;
            baseline.insert(relative(&path), digest(&bytes));
        }
    }
    Ok(())
}

impl WorkspaceFork {
    /// Copy `source` (the parent's workspace) into `target` (the child's
    /// empty private workspace), refusing when it exceeds `max_bytes` (or
    /// [`MAX_FORK_BYTES`]) or [`MAX_FORK_ENTRIES`].
    pub fn create(
        parent: crate::AgentId,
        source: &Path,
        target: &Path,
        max_bytes: Option<u64>,
    ) -> std::io::Result<Self> {
        let limit_bytes = max_bytes.unwrap_or(MAX_FORK_BYTES).min(MAX_FORK_BYTES);
        let mut budget = Budget {
            entries: MAX_FORK_ENTRIES,
            bytes: limit_bytes,
        };
        let mut baseline = BTreeMap::new();
        copy_tree(
            source,
            target,
            Path::new(""),
            &mut budget,
            limit_bytes,
            &mut baseline,
        )?;
        Ok(Self {
            parent,
            source: source.to_path_buf(),
            target: target.to_path_buf(),
            baseline,
        })
    }

    fn reported(path: &str) -> bool {
        let first = path.split('/').next().unwrap_or_default();
        !UNREPORTED_ROOT_DIRS.contains(&first) && !SKIPPED_ROOT_NAMES.contains(&first)
    }

    fn current_files(root: &Path) -> std::io::Result<BTreeMap<String, PathBuf>> {
        let mut files = BTreeMap::new();
        let mut pending = vec![PathBuf::new()];
        while let Some(directory) = pending.pop() {
            let entries = match std::fs::read_dir(root.join(&directory)) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for entry in entries {
                let entry = entry?;
                let path = directory.join(entry.file_name());
                let file_type = entry.file_type()?;
                if file_type.is_dir() {
                    pending.push(path);
                } else if file_type.is_file() {
                    files.insert(relative(&path), root.join(&path));
                }
            }
        }
        Ok(files)
    }

    /// What the child changed since the fork, as files and an `apply_patch`
    /// envelope. Reads both workspaces; changes neither.
    pub fn changes(&self) -> std::io::Result<WorkspaceChanges> {
        let current = Self::current_files(&self.target)?;
        let mut files = Vec::new();
        let mut operations = Vec::new();
        let mut patch_bytes = 0usize;
        let mut paths: Vec<&String> = current.keys().chain(self.baseline.keys()).collect();
        paths.sort();
        paths.dedup();
        for path in paths.into_iter().filter(|path| Self::reported(path)) {
            let before = self.baseline.get(path).cloned();
            let after_bytes = match current.get(path) {
                Some(file) => Some(std::fs::read(file)?),
                None => None,
            };
            let after = after_bytes.as_deref().map(digest);
            if before == after {
                continue;
            }
            let change = match (&before, &after) {
                (None, _) => FileChangeKind::Created,
                (Some(_), None) => FileChangeKind::Deleted,
                (Some(_), Some(_)) => FileChangeKind::Modified,
            };
            // The parent's file now, to detect a change made since the fork.
            let parent_now = match std::fs::read(self.source.join(path)) {
                Ok(bytes) => Some(bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            let conflict = parent_now.as_deref().map(digest) != before;
            let mut not_in_patch = None;
            if conflict {
                not_in_patch = Some("the parent's copy changed since the sub-agent started".into());
            } else if change == FileChangeKind::Deleted {
                not_in_patch = Some("deletions are applied with delete_file".into());
            } else {
                let new_text = after_bytes
                    .as_deref()
                    .and_then(|bytes| std::str::from_utf8(bytes).ok());
                let old_text = parent_now
                    .as_deref()
                    .map(|bytes| std::str::from_utf8(bytes).ok());
                match (change, new_text, old_text) {
                    (_, None, _) | (_, _, Some(None)) => {
                        not_in_patch = Some("binary content".into());
                    }
                    (FileChangeKind::Modified, Some(_), Some(Some(""))) => {
                        not_in_patch =
                            Some("the original file is empty; write it with write_file".into());
                    }
                    (_, Some(new_text), old_text) => {
                        let size = new_text.len() + old_text.flatten().map_or(0, str::len);
                        if patch_bytes + size > MAX_PATCH_BYTES {
                            not_in_patch =
                                Some(format!("the patch would exceed {MAX_PATCH_BYTES} bytes"));
                        } else {
                            patch_bytes += size;
                            operations.push(match old_text.flatten() {
                                None => serde_json::json!({
                                    "op": "create", "path": path, "content": new_text,
                                }),
                                Some(old_text) => serde_json::json!({
                                    "op": "update", "path": path,
                                    "hunks": [{"search": old_text, "replace": new_text}],
                                }),
                            });
                        }
                    }
                }
            }
            files.push(ForkFileChange {
                path: path.clone(),
                change,
                before_digest: before,
                after_digest: after,
                conflict,
                not_in_patch,
            });
        }
        Ok(WorkspaceChanges {
            files,
            patch: (!operations.is_empty()).then(
                || serde_json::json!({ "path": ".", "operations": operations, "dry_run": false }),
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fork_reports_changes_without_touching_the_parent() {
        let parent = tempfile::tempdir().unwrap();
        let child = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(parent.path().join("src")).unwrap();
        std::fs::write(parent.path().join("src/lib.rs"), "fn a() {}\n").unwrap();
        std::fs::write(parent.path().join("gone.txt"), "bye").unwrap();
        std::fs::write(parent.path().join("same.txt"), "same").unwrap();
        std::fs::create_dir(parent.path().join(".git")).unwrap();
        std::fs::write(parent.path().join(".git/HEAD"), "ref").unwrap();
        let fork =
            WorkspaceFork::create(uuid::Uuid::nil(), parent.path(), child.path(), None).unwrap();
        assert!(child.path().join(".git/HEAD").is_file(), ".git is copied");

        std::fs::write(child.path().join("src/lib.rs"), "fn a() { b() }\n").unwrap();
        std::fs::write(child.path().join("src/new.rs"), "fn b() {}\n").unwrap();
        std::fs::remove_file(child.path().join("gone.txt")).unwrap();
        std::fs::write(child.path().join(".git/HEAD"), "changed").unwrap();
        let changes = fork.changes().unwrap();
        let summary: Vec<(&str, FileChangeKind)> = changes
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.change))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("gone.txt", FileChangeKind::Deleted),
                ("src/lib.rs", FileChangeKind::Modified),
                ("src/new.rs", FileChangeKind::Created),
            ]
        );
        let operations = changes.patch.as_ref().unwrap()["operations"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(operations.len(), 2);
        assert_eq!(operations[0]["op"], "update");
        assert_eq!(operations[0]["hunks"][0]["search"], "fn a() {}\n");
        assert_eq!(operations[1]["op"], "create");
        assert!(changes.files[0].not_in_patch.is_some());
        assert_eq!(
            std::fs::read_to_string(parent.path().join("src/lib.rs")).unwrap(),
            "fn a() {}\n"
        );
        assert!(!parent.path().join("src/new.rs").exists());
    }

    #[test]
    fn a_parent_change_since_the_fork_is_a_conflict() {
        let parent = tempfile::tempdir().unwrap();
        let child = tempfile::tempdir().unwrap();
        std::fs::write(parent.path().join("a.txt"), "one").unwrap();
        let fork =
            WorkspaceFork::create(uuid::Uuid::nil(), parent.path(), child.path(), None).unwrap();
        std::fs::write(child.path().join("a.txt"), "child").unwrap();
        std::fs::write(parent.path().join("a.txt"), "parent").unwrap();
        let changes = fork.changes().unwrap();
        assert!(changes.files[0].conflict);
        assert!(changes.patch.is_none());
    }

    #[test]
    fn a_workspace_over_the_limit_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let child = tempfile::tempdir().unwrap();
        std::fs::write(parent.path().join("big.bin"), vec![0u8; 4096]).unwrap();
        let error =
            WorkspaceFork::create(uuid::Uuid::nil(), parent.path(), child.path(), Some(1024))
                .unwrap_err();
        assert!(error.to_string().contains("too large"), "{error}");
    }
}
