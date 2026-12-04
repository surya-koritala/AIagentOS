//! Autonomous multi-file code editing.
//!
//! Diff-based editing with atomic transactions and rollback support.

use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::resources::ResourceType;
use crate::tools::{ApprovalPolicy, SecurityAction, ToolBinding, ToolRegistry, ToolSecurity};

// ─── Data Model ──────────────────────────────────────────────────────────────

/// A single file edit operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEdit {
    pub path: PathBuf,
    pub operation: EditOperation,
}

/// Types of edit operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EditOperation {
    /// Replace text in a file (search → replace).
    Replace { search: String, replace: String },
    /// Create a new file with content.
    Create { content: String },
    /// Append content to a file.
    Append { content: String },
    /// Insert content at a specific line number.
    InsertAt { line: usize, content: String },
    /// Delete a file.
    Delete,
    /// Rename/move a file.
    Rename { new_path: PathBuf },
}

/// A transaction of multiple file edits (atomic apply/rollback).
#[derive(Debug, Clone)]
pub struct EditTransaction {
    pub edits: Vec<FileEdit>,
    backups: HashMap<PathBuf, Option<String>>, // path → original content (None = didn't exist)
    applied: bool,
}

impl Default for EditTransaction {
    fn default() -> Self {
        Self::new()
    }
}

impl EditTransaction {
    pub fn new() -> Self {
        Self {
            edits: Vec::new(),
            backups: HashMap::new(),
            applied: false,
        }
    }

    /// Add an edit to the transaction.
    pub fn add(&mut self, edit: FileEdit) {
        self.edits.push(edit);
    }

    /// Apply all edits atomically against the host filesystem. If any fails,
    /// roll back all.
    pub fn apply(&mut self) -> Result<Vec<String>, String> {
        self.apply_with(&mut HostFs)
    }

    /// Apply all edits atomically through `fs`. If any edit fails, every
    /// path touched so far is restored to its original content (or removed
    /// when it did not exist) and the error is returned.
    pub fn apply_with<F: EditFs>(&mut self, fs: &mut F) -> Result<Vec<String>, String> {
        let mut results = Vec::new();
        let edits = self.edits.clone();

        for (i, edit) in edits.iter().enumerate() {
            let path_display = edit.path.display().to_string();
            let outcome = self
                .backup(fs, edit)
                .and_then(|()| Self::apply_single(fs, edit));
            match outcome {
                Ok(msg) => results.push(msg),
                Err(e) => {
                    self.rollback_with(fs);
                    return Err(format!(
                        "Edit {} failed ({}), rolled back all changes: {}",
                        i + 1,
                        path_display,
                        e
                    ));
                }
            }
        }

        self.applied = true;
        Ok(results)
    }

    /// Record the original state of every path an edit can change, once.
    fn backup<F: EditFs>(&mut self, fs: &mut F, edit: &FileEdit) -> Result<(), String> {
        let mut paths = vec![edit.path.clone()];
        if let EditOperation::Rename { new_path } = &edit.operation {
            paths.push(new_path.clone());
        }
        for path in paths {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.backups.entry(path) {
                let original = fs.read(slot.key())?;
                slot.insert(original);
            }
        }
        Ok(())
    }

    /// Rollback all applied edits on the host filesystem.
    pub fn rollback(&mut self) {
        self.rollback_with(&mut HostFs);
    }

    /// Restore every backed-up path through `fs`. Restoration is best effort:
    /// a path that cannot be restored is skipped so the others still are.
    pub fn rollback_with<F: EditFs>(&mut self, fs: &mut F) {
        for (path, original) in &self.backups {
            match original {
                Some(content) => {
                    let _ = fs.write(path, content);
                }
                None => {
                    let _ = fs.remove(path);
                }
            }
        }
        self.applied = false;
    }

    /// Whether the last [`apply`](Self::apply) completed without rollback.
    pub fn is_applied(&self) -> bool {
        self.applied
    }

    fn apply_single<F: EditFs>(fs: &mut F, edit: &FileEdit) -> Result<String, String> {
        let existing = |fs: &mut F| -> Result<String, String> {
            fs.read(&edit.path)?
                .ok_or_else(|| format!("Can't read {}: not found", edit.path.display()))
        };
        match &edit.operation {
            EditOperation::Replace { search, replace } => {
                let content = existing(fs)?;
                if !content.contains(search.as_str()) {
                    return Err(format!("Search text not found in {}", edit.path.display()));
                }
                let new_content = content.replacen(search.as_str(), replace.as_str(), 1);
                fs.write(&edit.path, &new_content)?;
                Ok(format!("Replaced in {}", edit.path.display()))
            }
            EditOperation::Create { content } => {
                fs.write(&edit.path, content)?;
                Ok(format!("Created {}", edit.path.display()))
            }
            EditOperation::Append { content } => {
                let mut text = fs.read(&edit.path)?.unwrap_or_default();
                text.push_str(content);
                fs.write(&edit.path, &text)?;
                Ok(format!("Appended to {}", edit.path.display()))
            }
            EditOperation::InsertAt { line, content } => {
                let text = existing(fs)?;
                let mut lines: Vec<&str> = text.lines().collect();
                let idx = (*line).min(lines.len());
                lines.insert(idx, content.as_str());
                fs.write(&edit.path, &lines.join("\n"))?;
                Ok(format!(
                    "Inserted at line {} in {}",
                    line,
                    edit.path.display()
                ))
            }
            EditOperation::Delete => {
                fs.remove(&edit.path)?;
                Ok(format!("Deleted {}", edit.path.display()))
            }
            EditOperation::Rename { new_path } => {
                let content = existing(fs)?;
                fs.write(new_path, &content)?;
                fs.remove(&edit.path)?;
                Ok(format!(
                    "Renamed {} → {}",
                    edit.path.display(),
                    new_path.display()
                ))
            }
        }
    }
}

/// Storage an [`EditTransaction`] applies its edits to.
///
/// The host implementation is [`HostFs`]. The `apply_patch` tool supplies one
/// backed by the calling agent's sandbox workspace, so a transaction never
/// opens a host pathname on an agent's behalf.
pub trait EditFs {
    /// Read a UTF-8 file. `Ok(None)` means the file does not exist.
    fn read(&mut self, path: &std::path::Path) -> Result<Option<String>, String>;
    /// Create or replace a file, creating missing parent directories.
    fn write(&mut self, path: &std::path::Path, content: &str) -> Result<(), String>;
    /// Remove a file.
    fn remove(&mut self, path: &std::path::Path) -> Result<(), String>;
}

/// [`EditFs`] over the ambient host filesystem. For operator-side code only.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostFs;

impl EditFs for HostFs {
    fn read(&mut self, path: &std::path::Path) -> Result<Option<String>, String> {
        match std::fs::read_to_string(path) {
            Ok(content) => Ok(Some(content)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("Can't read {}: {}", path.display(), error)),
        }
    }

    fn write(&mut self, path: &std::path::Path, content: &str) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(path, content)
            .map_err(|error| format!("Can't write {}: {}", path.display(), error))
    }

    fn remove(&mut self, path: &std::path::Path) -> Result<(), String> {
        std::fs::remove_file(path)
            .map_err(|error| format!("Can't delete {}: {}", path.display(), error))
    }
}

// ─── Tool Registration ───────────────────────────────────────────────────────

/// Register file editing tools in the registry.
pub fn register_edit_tools(registry: &ToolRegistry) {
    registry.register(ToolBinding {
        name: "edit_file".into(),
        description: "Replace exact text in a file. `search` must match the file exactly and exactly once; if it matches several times the edit fails unless `replace_all` is true. Returns {edited, replacements, diff} where diff is a unified diff of the change.".into(),
        parameters_schema: serde_json::json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File path"},
                "search": {"type": "string", "description": "Exact text to find (must match exactly)"},
                "replace": {"type": "string", "description": "Text to replace it with"},
                "replace_all": {"type": "boolean", "description": "Replace every occurrence instead of requiring a unique match"}
            },
            "required": ["path", "search", "replace"]
        }),
        resource_type: ResourceType::Filesystem,
        operation: "edit".into(),
        security: ToolSecurity::argument(SecurityAction::Write, "path").sandboxed(),
    })
    .expect("built-in edit_file security declaration must be valid");

    registry
        .register(ToolBinding {
            name: "create_file".into(),
            description: "Create a new file with the given content.".into(),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path to create"},
                    "content": {"type": "string", "description": "File content"}
                },
                "required": ["path", "content"]
            }),
            resource_type: ResourceType::Filesystem,
            operation: "create".into(),
            security: ToolSecurity::argument(SecurityAction::Write, "path").sandboxed(),
        })
        .expect("built-in create_file security declaration must be valid");

    registry
        .register(ToolBinding {
            name: "delete_file".into(),
            description: "Delete a file.".into(),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {"path": {"type": "string", "description": "File path to delete"}},
                "required": ["path"]
            }),
            resource_type: ResourceType::Filesystem,
            operation: "delete".into(),
            security: ToolSecurity::argument(SecurityAction::Delete, "path")
                .with_approval(ApprovalPolicy::User)
                .sandboxed(),
        })
        .expect("built-in delete_file security declaration must be valid");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transaction_create_and_replace() {
        let dir = std::env::temp_dir().join(format!("edit_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("test.txt");
        std::fs::write(&file, "hello world").unwrap();

        let mut tx = EditTransaction::new();
        tx.add(FileEdit {
            path: file.clone(),
            operation: EditOperation::Replace {
                search: "world".into(),
                replace: "rust".into(),
            },
        });
        let results = tx.apply().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "hello rust");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn transaction_rollback_on_failure() {
        let dir = std::env::temp_dir().join(format!("edit_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file1 = dir.join("a.txt");
        let file2 = dir.join("b.txt");
        std::fs::write(&file1, "original").unwrap();
        // file2 doesn't exist — edit will fail

        let mut tx = EditTransaction::new();
        tx.add(FileEdit {
            path: file1.clone(),
            operation: EditOperation::Replace {
                search: "original".into(),
                replace: "modified".into(),
            },
        });
        tx.add(FileEdit {
            path: file2.clone(),
            operation: EditOperation::Replace {
                search: "x".into(),
                replace: "y".into(),
            },
        });

        let result = tx.apply();
        assert!(result.is_err());
        // file1 should be rolled back to original
        assert_eq!(std::fs::read_to_string(&file1).unwrap(), "original");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn transaction_create_delete_rename() {
        let dir = std::env::temp_dir().join(format!("edit_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let mut tx = EditTransaction::new();
        tx.add(FileEdit {
            path: dir.join("new.txt"),
            operation: EditOperation::Create {
                content: "new file".into(),
            },
        });
        tx.apply().unwrap();
        assert!(dir.join("new.txt").exists());

        let mut tx2 = EditTransaction::new();
        tx2.add(FileEdit {
            path: dir.join("new.txt"),
            operation: EditOperation::Rename {
                new_path: dir.join("renamed.txt"),
            },
        });
        tx2.apply().unwrap();
        assert!(!dir.join("new.txt").exists());
        assert!(dir.join("renamed.txt").exists());

        let mut tx3 = EditTransaction::new();
        tx3.add(FileEdit {
            path: dir.join("renamed.txt"),
            operation: EditOperation::Delete,
        });
        tx3.apply().unwrap();
        assert!(!dir.join("renamed.txt").exists());

        std::fs::remove_dir_all(&dir).ok();
    }
}
