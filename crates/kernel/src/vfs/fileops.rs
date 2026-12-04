//! Composite workspace file operations: paged reads, exact edits with a
//! diff, `grep`, `glob`, and the multi-file `apply_patch` transaction.
//!
//! Linux analogue: these are the coreutils of the agent VFS. They hold no
//! authority of their own. Every byte they read or write goes through a
//! [`WorkspaceFs`], whose production implementation ([`SandboxFs`]) issues the
//! sandbox's single-file primitives (`read`, `write`, `list`, `delete`, …)
//! against the agent's workspace directory capability. A composite operation
//! can therefore reach exactly what the same agent could reach with
//! `read_file`/`write_file`, one path at a time:
//!
//! - every sub-path is re-resolved by the sandbox (traversal and symlink
//!   boundary check) before it is used;
//! - directory walks never follow symlinks — a symlink entry is skipped;
//! - every sub-path is offered to the MAC path policy, so a rule that denies
//!   `secrets/**` still applies when the call names the workspace root.
//!
//! Results are JSON objects with stable field names so a verifier or receipt
//! layer can read them without parsing prose.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::editing::{EditFs, EditOperation, EditTransaction, FileEdit};
use crate::sandbox::SandboxManager;
use crate::{AgentId, SandboxId};

/// Default byte cap of one paged `read_file` result.
pub const READ_PAGE_DEFAULT_BYTES: usize = 64 * 1024;
/// Largest byte cap a caller may request for one `read_file` page.
pub const READ_PAGE_MAX_BYTES: usize = 1024 * 1024;
/// Largest unified diff returned by `edit_file` / `apply_patch`.
pub const MAX_DIFF_BYTES: usize = 64 * 1024;
/// Default and maximum number of `grep` matches returned.
pub const GREP_DEFAULT_RESULTS: usize = 100;
/// Hard ceiling for `grep` `max_results`.
pub const GREP_MAX_RESULTS: usize = 1_000;
/// Largest `context` (lines before/after) `grep` returns per match.
pub const GREP_MAX_CONTEXT: usize = 10;
/// Longest line text returned in one `grep` match, in characters.
pub const GREP_MAX_LINE_CHARS: usize = 400;
/// Default number of `glob` results returned.
pub const GLOB_DEFAULT_RESULTS: usize = 200;
/// Hard ceiling for `glob` `max_results`.
pub const GLOB_MAX_RESULTS: usize = 2_000;
/// Files and directories one walk may visit before reporting truncation.
pub const MAX_WALK_ENTRIES: usize = 20_000;
/// Deepest directory nesting a walk descends into.
pub const MAX_WALK_DEPTH: usize = 32;
/// Total file bytes one `grep` may read before reporting truncation.
pub const MAX_GREP_BYTES: usize = 64 * 1024 * 1024;
/// Most operations in one `apply_patch` call.
pub const MAX_PATCH_OPERATIONS: usize = 64;
/// Directory names a walk does not descend into. There is no `.gitignore`
/// support; this fixed list covers version-control metadata and the usual
/// build and dependency output directories.
pub const SKIPPED_DIRECTORIES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
];

/// Per-path policy consulted by composite operations. The production
/// implementation is the syscall gate's MAC engine.
pub trait PathPolicy: Send + Sync {
    /// Whether `agent` may perform `action` (`"read"` or `"write"`) on
    /// `resource`, a path in the same form a single-file tool would pass to
    /// the gate.
    fn allows(&self, agent: AgentId, action: &str, resource: &str) -> bool;
}

/// The single-file primitives a composite operation is built from. Paths are
/// in tool-argument form: relative to the workspace, or absolute inside it.
pub trait WorkspaceFs {
    /// Read a regular UTF-8 file.
    fn read(&self, path: &str) -> Result<String, String>;
    /// Create or atomically replace a regular file.
    fn write(&self, path: &str, content: &str) -> Result<(), String>;
    /// Remove a regular file.
    fn remove(&self, path: &str) -> Result<(), String>;
    /// Create a directory and its missing parents.
    fn create_dir(&self, path: &str) -> Result<(), String>;
    /// List a real (non-symlink) directory as `(name, kind)` pairs, where
    /// kind is `file`, `directory`, `symlink` or `other`.
    fn list(&self, path: &str) -> Result<Vec<(String, String)>, String>;
    /// Whether the path passes the sandbox boundary check.
    fn resolvable(&self, path: &str) -> bool;
    /// Whether policy admits `action` on `path`.
    fn allowed(&self, action: &str, path: &str) -> bool;
    /// Modification time in seconds since the Unix epoch, when available.
    fn modified(&self, path: &str) -> Option<u64>;
    /// Whether the caller cancelled the operation.
    fn cancelled(&self) -> bool;
}

/// [`WorkspaceFs`] over one agent's sandbox workspace.
pub(crate) struct SandboxFs<'a> {
    pub manager: &'a dyn SandboxManager,
    pub sandbox: SandboxId,
    pub agent: AgentId,
    pub policy: Option<&'a dyn PathPolicy>,
    pub cancellation: &'a CancellationToken,
    root: std::sync::OnceLock<Option<(PathBuf, cap_std::fs::Dir)>>,
}

impl<'a> SandboxFs<'a> {
    pub(crate) fn new(
        manager: &'a dyn SandboxManager,
        sandbox: SandboxId,
        agent: AgentId,
        policy: Option<&'a dyn PathPolicy>,
        cancellation: &'a CancellationToken,
    ) -> Self {
        Self {
            manager,
            sandbox,
            agent,
            policy,
            cancellation,
            root: std::sync::OnceLock::new(),
        }
    }

    fn primitive(&self, operation: &str, path: &str, mut extra: Value) -> Result<Value, String> {
        let resolved = self
            .manager
            .resolve_file_path(self.sandbox, Path::new(path))
            .map_err(|_| format!("path '{path}' is outside the workspace"))?;
        let resolved = resolved
            .to_str()
            .ok_or_else(|| format!("path '{path}' is not valid UTF-8"))?;
        if let Some(object) = extra.as_object_mut() {
            object.insert("path".into(), Value::String(resolved.to_string()));
        }
        self.manager
            .execute_filesystem_controlled(self.sandbox, operation, &extra, self.cancellation)
            .map_err(|error| error.to_string())
    }

    /// A directory capability for the workspace root, used only to read
    /// modification times without following symlinks out of the workspace.
    fn root(&self) -> Option<&(PathBuf, cap_std::fs::Dir)> {
        self.root
            .get_or_init(|| {
                let root = self
                    .manager
                    .resolve_file_path(self.sandbox, Path::new("."))
                    .ok()?;
                let directory =
                    cap_std::fs::Dir::open_ambient_dir(&root, cap_std::ambient_authority()).ok()?;
                Some((root, directory))
            })
            .as_ref()
    }
}

impl WorkspaceFs for SandboxFs<'_> {
    fn read(&self, path: &str) -> Result<String, String> {
        self.primitive("read", path, json!({}))?
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "sandbox read returned no content".to_string())
    }

    fn write(&self, path: &str, content: &str) -> Result<(), String> {
        self.primitive("write", path, json!({ "content": content }))
            .map(|_| ())
    }

    fn remove(&self, path: &str) -> Result<(), String> {
        self.primitive("delete", path, json!({})).map(|_| ())
    }

    fn create_dir(&self, path: &str) -> Result<(), String> {
        self.primitive("create_dir", path, json!({})).map(|_| ())
    }

    fn list(&self, path: &str) -> Result<Vec<(String, String)>, String> {
        let listing = self.primitive("list", path, json!({}))?;
        Ok(listing
            .get("details")
            .and_then(Value::as_array)
            .map(|details| {
                details
                    .iter()
                    .filter_map(|entry| {
                        Some((
                            entry.get("name")?.as_str()?.to_string(),
                            entry.get("kind")?.as_str()?.to_string(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    fn resolvable(&self, path: &str) -> bool {
        self.manager
            .resolve_file_path(self.sandbox, Path::new(path))
            .is_ok()
    }

    fn allowed(&self, action: &str, path: &str) -> bool {
        self.policy
            .is_none_or(|policy| policy.allows(self.agent, action, path))
    }

    fn modified(&self, path: &str) -> Option<u64> {
        let (root, directory) = self.root()?;
        let resolved = self
            .manager
            .resolve_file_path(self.sandbox, Path::new(path))
            .ok()?;
        let relative = resolved.strip_prefix(root).ok()?;
        let metadata = directory.symlink_metadata(relative).ok()?;
        if metadata.file_type().is_symlink() {
            return None;
        }
        let modified = metadata.modified().ok()?.into_std();
        modified
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|elapsed| elapsed.as_secs())
    }

    fn cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }
}

/// Whether a filesystem request is served by this module rather than by one
/// sandbox primitive. A `read` without paging arguments stays a primitive so
/// existing callers see exactly the old result.
pub fn is_composite(operation: &str, parameters: &Value) -> bool {
    match operation {
        "grep" | "glob" | "patch" | "edit" => true,
        "read" => ["offset", "limit", "line_numbers", "max_bytes"]
            .iter()
            .any(|name| parameters.get(name).is_some()),
        _ => false,
    }
}

/// Execute one composite operation. `base` is the path argument exactly as it
/// was authorized by the gate.
pub fn execute(
    fs: &dyn WorkspaceFs,
    operation: &str,
    base: &str,
    parameters: &Value,
) -> Result<Value, String> {
    match operation {
        "read" => read_page(fs, base, parameters),
        "edit" => edit(fs, base, parameters),
        "grep" => grep(fs, base, parameters),
        "glob" => glob(fs, base, parameters),
        "patch" => patch(fs, base, parameters),
        _ => Err(format!("unsupported composite operation '{operation}'")),
    }
}

fn optional_usize(parameters: &Value, name: &str) -> Result<Option<usize>, String> {
    match parameters.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .map(Some)
            .ok_or_else(|| format!("'{name}' must be a non-negative integer")),
    }
}

fn optional_bool(parameters: &Value, name: &str) -> Result<bool, String> {
    match parameters.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("'{name}' must be a boolean")),
    }
}

fn required_str<'a>(parameters: &'a Value, name: &str) -> Result<&'a str, String> {
    parameters
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("'{name}' must be a string"))
}

/// Join a caller-supplied relative path onto the authorized base. The result
/// is never outside the base lexically: absolute paths, drive prefixes and
/// `..` segments are rejected rather than folded.
pub fn join_relative(base: &str, relative: &str) -> Result<String, String> {
    let denied =
        || format!("path '{relative}' must be relative to the patch root and stay inside it");
    if relative.trim().is_empty() || relative.contains('\0') {
        return Err("path must be a non-empty string".into());
    }
    let portable = relative.replace('\\', "/");
    if portable.starts_with('/') || portable.as_bytes().get(1) == Some(&b':') {
        return Err(denied());
    }
    let mut segments = Vec::new();
    for segment in portable.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err(denied()),
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return Err(denied());
    }
    let relative = segments.join("/");
    let base = base.trim_end_matches('/');
    Ok(if base.is_empty() || base == "." {
        relative
    } else {
        format!("{base}/{relative}")
    })
}

fn child(base: &str, name: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.is_empty() && base.starts_with('/') {
        format!("/{name}")
    } else if trimmed.is_empty() || trimmed == "." {
        name.to_string()
    } else {
        format!("{trimmed}/{name}")
    }
}

// ─── read paging ─────────────────────────────────────────────────────────────

fn read_page(fs: &dyn WorkspaceFs, path: &str, parameters: &Value) -> Result<Value, String> {
    let offset = optional_usize(parameters, "offset")?.unwrap_or(1).max(1);
    let limit = optional_usize(parameters, "limit")?;
    let line_numbers = optional_bool(parameters, "line_numbers")?;
    let max_bytes = optional_usize(parameters, "max_bytes")?
        .unwrap_or(READ_PAGE_DEFAULT_BYTES)
        .clamp(1, READ_PAGE_MAX_BYTES);
    if limit == Some(0) {
        return Err("'limit' must be at least 1".into());
    }
    let content = fs.read(path)?;
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let total_lines = lines.len();

    let mut page = String::new();
    let mut next = offset;
    let mut line_truncated = false;
    while next <= total_lines && limit.is_none_or(|limit| next - offset < limit) {
        let line = lines[next - 1];
        let rendered = if line_numbers {
            format!("{next:>6}\t{line}")
        } else {
            line.to_string()
        };
        if page.len() + rendered.len() > max_bytes {
            if page.is_empty() {
                // One line larger than the cap: return its head so the caller
                // always makes progress.
                let mut cut = max_bytes.min(rendered.len());
                while !rendered.is_char_boundary(cut) {
                    cut -= 1;
                }
                page.push_str(&rendered[..cut]);
                line_truncated = true;
                next += 1;
            }
            break;
        }
        page.push_str(&rendered);
        next += 1;
    }
    let truncated = next <= total_lines || line_truncated;
    let end_line = next.saturating_sub(1).min(total_lines);
    Ok(json!({
        "path": path,
        "content": page,
        "start_line": offset,
        "end_line": end_line,
        "total_lines": total_lines,
        "total_bytes": content.len(),
        "truncated": truncated,
        "line_truncated": line_truncated,
        "next_offset": (next <= total_lines).then_some(next),
    }))
}

// ─── exact edit ──────────────────────────────────────────────────────────────

/// Apply one exact search/replace to `content`. Fails when the search text is
/// absent, or matches more than once without `replace_all`.
pub fn replace_exact(
    content: &str,
    search: &str,
    replace: &str,
    replace_all: bool,
    path: &str,
) -> Result<(String, usize), String> {
    if search.is_empty() {
        return Err("edit search text must not be empty".into());
    }
    let matches = content.matches(search).count();
    match matches {
        0 => Err(format!(
            "edit search text was not found in '{path}'; it must match the file exactly, including whitespace"
        )),
        1 => Ok((content.replacen(search, replace, 1), 1)),
        _ if replace_all => Ok((content.replace(search, replace), matches)),
        _ => Err(format!(
            "edit search text is ambiguous: it matches {matches} times in '{path}'; add surrounding lines to make it unique, or pass replace_all: true"
        )),
    }
}

fn edit(fs: &dyn WorkspaceFs, path: &str, parameters: &Value) -> Result<Value, String> {
    let search = required_str(parameters, "search")?;
    let replace = parameters
        .get("replace")
        .and_then(Value::as_str)
        .unwrap_or("");
    let replace_all = optional_bool(parameters, "replace_all")?;
    let original = fs.read(path)?;
    let (updated, replacements) = replace_exact(&original, search, replace, replace_all, path)?;
    fs.write(path, &updated)?;
    let (diff, diff_truncated) = bounded_diff(&unified_diff(path, path, &original, &updated));
    Ok(json!({
        "edited": true,
        "path": path,
        "replacements": replacements,
        "diff": diff,
        "diff_truncated": diff_truncated,
    }))
}

// ─── unified diff ────────────────────────────────────────────────────────────

fn bounded_diff(diff: &str) -> (String, bool) {
    if diff.len() <= MAX_DIFF_BYTES {
        return (diff.to_string(), false);
    }
    let mut cut = MAX_DIFF_BYTES;
    while !diff.is_char_boundary(cut) {
        cut -= 1;
    }
    (format!("{}\n... diff truncated ...\n", &diff[..cut]), true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffOp {
    Keep,
    Remove,
    Add,
}

/// Line-level edit script from `old` to `new`.
fn diff_ops(old: &[&str], new: &[&str]) -> Vec<(DiffOp, usize, usize)> {
    let prefix = old
        .iter()
        .zip(new.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(left, right)| left == right)
        .count();
    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];
    let mut ops = Vec::with_capacity(old.len().max(new.len()));
    for index in 0..prefix {
        ops.push((DiffOp::Keep, index, index));
    }
    // The LCS table is quadratic; past this size the middle is reported as one
    // replaced block, which is still a correct diff.
    const MAX_CELLS: usize = 4_000_000;
    if old_mid.len().saturating_mul(new_mid.len()) <= MAX_CELLS {
        let rows = old_mid.len();
        let columns = new_mid.len();
        let mut table = vec![0_u32; (rows + 1) * (columns + 1)];
        let at = |row: usize, column: usize| row * (columns + 1) + column;
        for row in (0..rows).rev() {
            for column in (0..columns).rev() {
                table[at(row, column)] = if old_mid[row] == new_mid[column] {
                    table[at(row + 1, column + 1)] + 1
                } else {
                    table[at(row + 1, column)].max(table[at(row, column + 1)])
                };
            }
        }
        let (mut row, mut column) = (0, 0);
        while row < rows && column < columns {
            if old_mid[row] == new_mid[column] {
                ops.push((DiffOp::Keep, prefix + row, prefix + column));
                row += 1;
                column += 1;
            } else if table[at(row + 1, column)] >= table[at(row, column + 1)] {
                ops.push((DiffOp::Remove, prefix + row, prefix + column));
                row += 1;
            } else {
                ops.push((DiffOp::Add, prefix + row, prefix + column));
                column += 1;
            }
        }
        for index in row..rows {
            ops.push((DiffOp::Remove, prefix + index, prefix + columns));
        }
        for index in column..columns {
            ops.push((DiffOp::Add, prefix + rows, prefix + index));
        }
    } else {
        for index in 0..old_mid.len() {
            ops.push((DiffOp::Remove, prefix + index, prefix));
        }
        for index in 0..new_mid.len() {
            ops.push((DiffOp::Add, prefix + old_mid.len(), prefix + index));
        }
    }
    for index in 0..suffix {
        ops.push((
            DiffOp::Keep,
            old.len() - suffix + index,
            new.len() - suffix + index,
        ));
    }
    ops
}

/// Render a unified diff (three lines of context) between two texts. Returns
/// an empty string when they are equal. `/dev/null` names a side that does not
/// exist.
pub fn unified_diff(old_name: &str, new_name: &str, old: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    const CONTEXT: usize = 3;
    let old_lines: Vec<&str> = old.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = new.split_inclusive('\n').collect();
    let ops = diff_ops(&old_lines, &new_lines);
    let label = |name: &str, prefix: &str| {
        if name == "/dev/null" {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        }
    };
    let mut output = format!(
        "--- {}\n+++ {}\n",
        label(old_name, "a"),
        label(new_name, "b")
    );

    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter(|(_, (op, _, _))| *op != DiffOp::Keep)
        .map(|(index, _)| index)
        .collect();
    let mut cursor = 0;
    while cursor < changed.len() {
        let start = changed[cursor].saturating_sub(CONTEXT);
        let mut last = changed[cursor];
        while cursor + 1 < changed.len() && changed[cursor + 1] <= last + 2 * CONTEXT + 1 {
            cursor += 1;
            last = changed[cursor];
        }
        cursor += 1;
        let end = (last + CONTEXT + 1).min(ops.len());
        let hunk = &ops[start..end];
        let old_count = hunk.iter().filter(|(op, _, _)| *op != DiffOp::Add).count();
        let new_count = hunk
            .iter()
            .filter(|(op, _, _)| *op != DiffOp::Remove)
            .count();
        let (_, old_start, new_start) = hunk[0];
        output.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            if old_count == 0 {
                old_start
            } else {
                old_start + 1
            },
            old_count,
            if new_count == 0 {
                new_start
            } else {
                new_start + 1
            },
            new_count
        ));
        for (op, old_index, new_index) in hunk {
            let (marker, line) = match op {
                DiffOp::Keep => (' ', old_lines[*old_index]),
                DiffOp::Remove => ('-', old_lines[*old_index]),
                DiffOp::Add => ('+', new_lines[*new_index]),
            };
            output.push(marker);
            output.push_str(line);
            if !line.ends_with('\n') {
                output.push_str("\n\\ No newline at end of file\n");
            }
        }
    }
    output
}

// ─── walk, glob matching ─────────────────────────────────────────────────────

/// Match one path segment against a pattern segment with `*` and `?`.
fn segment_match(pattern: &[u8], value: &[u8]) -> bool {
    match pattern.split_first() {
        None => value.is_empty(),
        Some((b'*', rest)) => (0..=value.len()).any(|skip| segment_match(rest, &value[skip..])),
        Some((b'?', rest)) => !value.is_empty() && segment_match(rest, &value[1..]),
        Some((expected, rest)) => {
            value.first() == Some(expected) && segment_match(rest, &value[1..])
        }
    }
}

fn segments_match(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|skip| segments_match(rest, &path[skip..])),
        Some((segment, rest)) => path.split_first().is_some_and(|(name, remaining)| {
            segment_match(segment.as_bytes(), name.as_bytes()) && segments_match(rest, remaining)
        }),
    }
}

/// Match a `/`-separated relative path against a glob. `*` and `?` stay within
/// one segment, `**` spans any number of segments, and a pattern without `/`
/// matches the file name at any depth (so `*.rs` finds every Rust file).
pub fn glob_matches(pattern: &str, relative: &str) -> bool {
    let pattern = pattern.replace('\\', "/");
    let pattern = pattern.trim_start_matches("./");
    let path: Vec<&str> = relative
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if !pattern.contains('/') {
        return path
            .last()
            .is_some_and(|name| segment_match(pattern.as_bytes(), name.as_bytes()));
    }
    let segments: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    segments_match(&segments, &path)
}

struct Walk {
    /// `(path in tool-argument form, path relative to the walk root)`.
    files: Vec<(String, String)>,
    truncated: bool,
}

/// Collect regular files under `base` without following symlinks. When `base`
/// is itself a file, the walk yields just that file.
fn walk(fs: &dyn WorkspaceFs, base: &str) -> Result<Walk, String> {
    let mut walk = Walk {
        files: Vec::new(),
        truncated: false,
    };
    let entries = match fs.list(base) {
        Ok(entries) => entries,
        Err(list_error) => {
            // Not a directory: accept it as a single file when it reads.
            return if fs.resolvable(base) && fs.allowed("read", base) && fs.read(base).is_ok() {
                let name = base.rsplit('/').next().unwrap_or(base).to_string();
                walk.files.push((base.to_string(), name));
                Ok(walk)
            } else {
                Err(format!("cannot search '{base}': {list_error}"))
            };
        }
    };
    let mut visited = 0_usize;
    let mut stack = vec![(base.to_string(), String::new(), 0_usize, entries)];
    while let Some((directory, relative, depth, entries)) = stack.pop() {
        for (name, kind) in entries {
            if fs.cancelled() {
                return Err("search cancelled".into());
            }
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                walk.truncated = true;
                return Ok(walk);
            }
            let path = child(&directory, &name);
            let relative_path = if relative.is_empty() {
                name.clone()
            } else {
                format!("{relative}/{name}")
            };
            match kind.as_str() {
                "file" => walk.files.push((path, relative_path)),
                "directory" => {
                    if SKIPPED_DIRECTORIES.contains(&name.as_str()) {
                        continue;
                    }
                    if depth + 1 > MAX_WALK_DEPTH {
                        walk.truncated = true;
                        continue;
                    }
                    // An unreadable or oversized directory is skipped rather
                    // than failing the whole search.
                    match fs.list(&path) {
                        Ok(children) => stack.push((path, relative_path, depth + 1, children)),
                        Err(_) => walk.truncated = true,
                    }
                }
                // Symlinks and special files are never followed or opened.
                _ => {}
            }
        }
    }
    walk.files.sort();
    Ok(walk)
}

// ─── grep ────────────────────────────────────────────────────────────────────

fn clip(line: &str) -> String {
    let line = line.trim_end_matches(['\n', '\r']);
    if line.chars().count() <= GREP_MAX_LINE_CHARS {
        line.to_string()
    } else {
        let mut clipped: String = line.chars().take(GREP_MAX_LINE_CHARS).collect();
        clipped.push('…');
        clipped
    }
}

fn grep(fs: &dyn WorkspaceFs, base: &str, parameters: &Value) -> Result<Value, String> {
    let pattern = required_str(parameters, "pattern")?;
    let include = match parameters.get("glob") {
        None | Some(Value::Null) => None,
        Some(Value::String(glob)) => Some(glob.as_str()),
        Some(_) => return Err("'glob' must be a string".into()),
    };
    let context = optional_usize(parameters, "context")?
        .unwrap_or(0)
        .min(GREP_MAX_CONTEXT);
    let max_results = optional_usize(parameters, "max_results")?
        .unwrap_or(GREP_DEFAULT_RESULTS)
        .clamp(1, GREP_MAX_RESULTS);
    let regex = regex::RegexBuilder::new(pattern)
        .case_insensitive(optional_bool(parameters, "case_insensitive")?)
        .size_limit(1 << 20)
        .build()
        .map_err(|error| format!("invalid regular expression: {error}"))?;

    let walk = walk(fs, base)?;
    let mut truncated = walk.truncated;
    let mut matches = Vec::new();
    let (mut searched, mut skipped, mut bytes) = (0_usize, 0_usize, 0_usize);
    'files: for (path, relative) in &walk.files {
        if fs.cancelled() {
            return Err("search cancelled".into());
        }
        if include.is_some_and(|glob| !glob_matches(glob, relative)) {
            continue;
        }
        if !fs.allowed("read", path) {
            continue;
        }
        if bytes >= MAX_GREP_BYTES {
            truncated = true;
            break;
        }
        // Binary, oversized and special files fail the UTF-8 read primitive.
        let Ok(content) = fs.read(path) else {
            skipped += 1;
            continue;
        };
        searched += 1;
        bytes += content.len();
        let lines: Vec<&str> = content.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if !regex.is_match(line) {
                continue;
            }
            if matches.len() == max_results {
                truncated = true;
                break 'files;
            }
            let mut entry = json!({
                "path": path,
                "line": index + 1,
                "text": clip(line),
            });
            if context > 0 {
                let before: Vec<String> = lines[index.saturating_sub(context)..index]
                    .iter()
                    .map(|line| clip(line))
                    .collect();
                let after: Vec<String> = lines[index + 1..(index + 1 + context).min(lines.len())]
                    .iter()
                    .map(|line| clip(line))
                    .collect();
                entry["before"] = json!(before);
                entry["after"] = json!(after);
            }
            matches.push(entry);
        }
    }
    Ok(json!({
        "pattern": pattern,
        "path": base,
        "match_count": matches.len(),
        "matches": matches,
        "files_searched": searched,
        "files_skipped": skipped,
        "truncated": truncated,
    }))
}

// ─── glob ────────────────────────────────────────────────────────────────────

fn glob(fs: &dyn WorkspaceFs, base: &str, parameters: &Value) -> Result<Value, String> {
    let pattern = required_str(parameters, "pattern")?;
    if pattern.trim().is_empty() {
        return Err("'pattern' must not be empty".into());
    }
    let max_results = optional_usize(parameters, "max_results")?
        .unwrap_or(GLOB_DEFAULT_RESULTS)
        .clamp(1, GLOB_MAX_RESULTS);
    let walk = walk(fs, base)?;
    let mut found: Vec<(Option<u64>, String)> = walk
        .files
        .iter()
        .filter(|(path, relative)| glob_matches(pattern, relative) && fs.allowed("read", path))
        .map(|(path, _)| (fs.modified(path), path.clone()))
        .collect();
    // Most recently modified first; ties and unknown times by path.
    found.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    let total = found.len();
    found.truncate(max_results);
    let files: Vec<Value> = found
        .into_iter()
        .map(|(modified, path)| json!({ "path": path, "modified": modified }))
        .collect();
    Ok(json!({
        "pattern": pattern,
        "path": base,
        "files": files,
        "total_matches": total,
        "truncated": walk.truncated || total > max_results,
    }))
}

// ─── apply_patch ─────────────────────────────────────────────────────────────

/// [`EditFs`] adapter that routes an [`EditTransaction`] through the
/// workspace primitives. Transaction paths are tool-argument paths.
struct TransactionFs<'a> {
    fs: &'a dyn WorkspaceFs,
}

impl TransactionFs<'_> {
    fn text(path: &Path) -> Result<&str, String> {
        path.to_str()
            .ok_or_else(|| "patch path is not valid UTF-8".to_string())
    }

    fn exists(&self, path: &str) -> bool {
        let (parent, name) = match path.rsplit_once('/') {
            Some((parent, name)) if !parent.is_empty() => (parent, name),
            Some((_, name)) => ("/", name),
            None => (".", path),
        };
        self.fs.list(parent).is_ok_and(|entries| {
            entries
                .iter()
                .any(|(entry, kind)| entry == name && kind == "file")
        })
    }
}

impl EditFs for TransactionFs<'_> {
    fn read(&mut self, path: &Path) -> Result<Option<String>, String> {
        let path = Self::text(path)?;
        if !self.exists(path) {
            return Ok(None);
        }
        self.fs.read(path).map(Some)
    }

    fn write(&mut self, path: &Path, content: &str) -> Result<(), String> {
        let path = Self::text(path)?;
        if let Some((parent, _)) = path.rsplit_once('/') {
            if !parent.is_empty() && self.fs.list(parent).is_err() {
                self.fs.create_dir(parent)?;
            }
        }
        self.fs.write(path, content)
    }

    fn remove(&mut self, path: &Path) -> Result<(), String> {
        self.fs.remove(Self::text(path)?)
    }
}

fn patch(fs: &dyn WorkspaceFs, base: &str, parameters: &Value) -> Result<Value, String> {
    let operations = parameters
        .get("operations")
        .and_then(Value::as_array)
        .ok_or("'operations' must be an array")?;
    if operations.is_empty() || operations.len() > MAX_PATCH_OPERATIONS {
        return Err(format!(
            "'operations' must contain 1 to {MAX_PATCH_OPERATIONS} entries"
        ));
    }
    let dry_run = optional_bool(parameters, "dry_run")?;
    let mut probe = TransactionFs { fs };

    // Plan the whole patch in memory first. `overlay` holds the planned final
    // state of every touched path (`None` = absent); `originals` the state on
    // disk. Nothing is written until every operation has validated.
    let mut overlay: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut originals: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut summary = Vec::new();
    let mut touch = |path: &str,
                     overlay: &mut BTreeMap<String, Option<String>>|
     -> Result<Option<String>, String> {
        if let Some(current) = overlay.get(path) {
            return Ok(current.clone());
        }
        if !fs.resolvable(path) {
            return Err(format!("path '{path}' is outside the workspace"));
        }
        if !fs.allowed("write", path) {
            return Err(format!("policy denies writing '{path}'"));
        }
        let current = probe.read(Path::new(path))?;
        originals.insert(path.to_string(), current.clone());
        overlay.insert(path.to_string(), current.clone());
        Ok(current)
    };

    for (index, operation) in operations.iter().enumerate() {
        let fail = |message: String| format!("operation {}: {message}", index + 1);
        let kind = required_str(operation, "op").map_err(&fail)?;
        let path =
            join_relative(base, required_str(operation, "path").map_err(&fail)?).map_err(&fail)?;
        match kind {
            "create" => {
                let content = required_str(operation, "content").map_err(&fail)?;
                if touch(&path, &mut overlay).map_err(&fail)?.is_some() {
                    return Err(fail(format!(
                        "'{path}' already exists; use an update operation"
                    )));
                }
                overlay.insert(path.clone(), Some(content.to_string()));
                summary.push(json!({"path": path, "action": "created"}));
            }
            "update" => {
                let hunks = operation
                    .get("hunks")
                    .and_then(Value::as_array)
                    .filter(|hunks| !hunks.is_empty())
                    .ok_or_else(|| fail("'hunks' must be a non-empty array".into()))?;
                let mut content = touch(&path, &mut overlay).map_err(&fail)?.ok_or_else(|| {
                    fail(format!("'{path}' does not exist; use a create operation"))
                })?;
                let mut replacements = 0;
                for (hunk_index, hunk) in hunks.iter().enumerate() {
                    let hunk_fail =
                        |message: String| fail(format!("hunk {}: {message}", hunk_index + 1));
                    let search = required_str(hunk, "search").map_err(&hunk_fail)?;
                    let replace = required_str(hunk, "replace").map_err(&hunk_fail)?;
                    let replace_all = optional_bool(hunk, "replace_all").map_err(&hunk_fail)?;
                    let (updated, count) =
                        replace_exact(&content, search, replace, replace_all, &path)
                            .map_err(&hunk_fail)?;
                    content = updated;
                    replacements += count;
                }
                overlay.insert(path.clone(), Some(content));
                summary
                    .push(json!({"path": path, "action": "updated", "replacements": replacements}));
            }
            "move" => {
                let to = join_relative(base, required_str(operation, "to").map_err(&fail)?)
                    .map_err(&fail)?;
                let content = touch(&path, &mut overlay)
                    .map_err(&fail)?
                    .ok_or_else(|| fail(format!("'{path}' does not exist")))?;
                if to == path {
                    return Err(fail("'to' must differ from 'path'".into()));
                }
                if touch(&to, &mut overlay).map_err(&fail)?.is_some() {
                    return Err(fail(format!("'{to}' already exists")));
                }
                overlay.insert(path.clone(), None);
                overlay.insert(to.clone(), Some(content));
                summary.push(json!({"path": path, "action": "moved", "to": to}));
            }
            "delete" => {
                return Err(fail(format!(
                    "apply_patch does not delete files. Deleting needs its own approval: remove this operation and call the delete_file tool for '{path}'"
                )));
            }
            other => {
                return Err(fail(format!(
                    "unknown op '{other}'; expected create, update, move or delete"
                )));
            }
        }
    }

    let mut transaction = EditTransaction::new();
    let mut diff = String::new();
    let mut files_changed = 0;
    for (path, planned) in &overlay {
        let original = originals.get(path).cloned().flatten();
        if &original == planned {
            continue;
        }
        files_changed += 1;
        let (old_name, new_name) = (
            if original.is_some() {
                path.as_str()
            } else {
                "/dev/null"
            },
            if planned.is_some() {
                path.as_str()
            } else {
                "/dev/null"
            },
        );
        diff.push_str(&unified_diff(
            old_name,
            new_name,
            original.as_deref().unwrap_or(""),
            planned.as_deref().unwrap_or(""),
        ));
        transaction.add(FileEdit {
            path: PathBuf::from(path),
            operation: match planned {
                Some(content) => EditOperation::Create {
                    content: content.clone(),
                },
                None => EditOperation::Delete,
            },
        });
    }
    if !dry_run {
        transaction.apply_with(&mut TransactionFs { fs })?;
    }
    let (diff, diff_truncated) = bounded_diff(&diff);
    Ok(json!({
        "applied": !dry_run,
        "dry_run": dry_run,
        "files_changed": files_changed,
        "files": summary,
        "diff": diff,
        "diff_truncated": diff_truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Test double over a temporary host directory. It mirrors the sandbox
    /// primitives closely enough for the composite logic: symlinks are
    /// reported, never followed.
    struct DirFs {
        root: tempfile::TempDir,
        denied: Vec<String>,
        fail_writes_to: RefCell<Option<String>>,
    }

    impl DirFs {
        fn new() -> Self {
            Self {
                root: tempfile::tempdir().unwrap(),
                denied: Vec::new(),
                fail_writes_to: RefCell::new(None),
            }
        }
        fn host(&self, path: &str) -> PathBuf {
            self.root.path().join(path)
        }
        fn put(&self, path: &str, content: &str) {
            let host = self.host(path);
            std::fs::create_dir_all(host.parent().unwrap()).unwrap();
            std::fs::write(host, content).unwrap();
        }
        fn get(&self, path: &str) -> Option<String> {
            std::fs::read_to_string(self.host(path)).ok()
        }
    }

    impl WorkspaceFs for DirFs {
        fn read(&self, path: &str) -> Result<String, String> {
            let host = self.host(path);
            let metadata = std::fs::symlink_metadata(&host).map_err(|error| error.to_string())?;
            if !metadata.is_file() {
                return Err("not a regular file".into());
            }
            std::fs::read_to_string(host).map_err(|error| error.to_string())
        }
        fn write(&self, path: &str, content: &str) -> Result<(), String> {
            if self.fail_writes_to.borrow().as_deref() == Some(path) {
                return Err("injected write failure".into());
            }
            std::fs::write(self.host(path), content).map_err(|error| error.to_string())
        }
        fn remove(&self, path: &str) -> Result<(), String> {
            std::fs::remove_file(self.host(path)).map_err(|error| error.to_string())
        }
        fn create_dir(&self, path: &str) -> Result<(), String> {
            std::fs::create_dir_all(self.host(path)).map_err(|error| error.to_string())
        }
        fn list(&self, path: &str) -> Result<Vec<(String, String)>, String> {
            let host = self.host(path);
            let metadata = std::fs::symlink_metadata(&host).map_err(|error| error.to_string())?;
            if !metadata.is_dir() {
                return Err("not a directory".into());
            }
            let mut entries = Vec::new();
            for entry in std::fs::read_dir(host).map_err(|error| error.to_string())? {
                let entry = entry.map_err(|error| error.to_string())?;
                let kind = entry.file_type().map_err(|error| error.to_string())?;
                let kind = if kind.is_symlink() {
                    "symlink"
                } else if kind.is_dir() {
                    "directory"
                } else {
                    "file"
                };
                entries.push((entry.file_name().into_string().unwrap(), kind.to_string()));
            }
            entries.sort();
            Ok(entries)
        }
        fn resolvable(&self, path: &str) -> bool {
            !path.starts_with('/') && !path.split('/').any(|part| part == "..")
        }
        fn allowed(&self, _action: &str, path: &str) -> bool {
            !self.denied.iter().any(|denied| path.starts_with(denied))
        }
        fn modified(&self, path: &str) -> Option<u64> {
            let modified = std::fs::metadata(self.host(path)).ok()?.modified().ok()?;
            Some(
                modified
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()?
                    .as_secs(),
            )
        }
        fn cancelled(&self) -> bool {
            false
        }
    }

    #[test]
    fn read_without_paging_arguments_is_not_composite() {
        assert!(!is_composite("read", &json!({"path": "a"})));
        assert!(is_composite("read", &json!({"path": "a", "offset": 2})));
        assert!(is_composite("edit", &json!({"path": "a"})));
        assert!(!is_composite("write", &json!({"path": "a"})));
    }

    #[test]
    fn read_pages_by_line_with_next_offset() {
        let fs = DirFs::new();
        fs.put("f.txt", "one\ntwo\nthree\nfour\n");
        let page = execute(&fs, "read", "f.txt", &json!({"offset": 2, "limit": 2})).unwrap();
        assert_eq!(page["content"], "two\nthree\n");
        assert_eq!(page["start_line"], 2);
        assert_eq!(page["end_line"], 3);
        assert_eq!(page["total_lines"], 4);
        assert_eq!(page["truncated"], true);
        assert_eq!(page["next_offset"], 4);

        let rest = execute(&fs, "read", "f.txt", &json!({"offset": 4})).unwrap();
        assert_eq!(rest["content"], "four\n");
        assert_eq!(rest["truncated"], false);
        assert_eq!(rest["next_offset"], Value::Null);
    }

    #[test]
    fn read_numbers_lines_and_respects_the_byte_cap() {
        let fs = DirFs::new();
        fs.put("f.txt", "alpha\nbeta\ngamma\n");
        let numbered = execute(&fs, "read", "f.txt", &json!({"line_numbers": true})).unwrap();
        assert_eq!(
            numbered["content"],
            "     1\talpha\n     2\tbeta\n     3\tgamma\n"
        );

        let capped = execute(&fs, "read", "f.txt", &json!({"max_bytes": 8})).unwrap();
        assert_eq!(capped["content"], "alpha\n");
        assert_eq!(capped["truncated"], true);
        assert_eq!(capped["next_offset"], 2);

        // A single line longer than the cap still makes progress.
        let tiny = execute(&fs, "read", "f.txt", &json!({"max_bytes": 3})).unwrap();
        assert_eq!(tiny["content"], "alp");
        assert_eq!(tiny["line_truncated"], true);
        assert_eq!(tiny["next_offset"], 2);

        let past = execute(&fs, "read", "f.txt", &json!({"offset": 99})).unwrap();
        assert_eq!(past["content"], "");
        assert_eq!(past["truncated"], false);
    }

    #[test]
    fn edit_reports_diff_and_replacement_count() {
        let fs = DirFs::new();
        fs.put("f.txt", "a\nhello world\nb\n");
        let result = execute(
            &fs,
            "edit",
            "f.txt",
            &json!({"search": "world", "replace": "rust"}),
        )
        .unwrap();
        assert_eq!(result["replacements"], 1);
        assert_eq!(fs.get("f.txt").unwrap(), "a\nhello rust\nb\n");
        let diff = result["diff"].as_str().unwrap();
        assert!(diff.starts_with("--- a/f.txt\n+++ b/f.txt\n@@ -1,3 +1,3 @@\n"));
        assert!(diff.contains("-hello world\n+hello rust\n"));
    }

    #[test]
    fn edit_fails_clearly_on_missing_or_ambiguous_search() {
        let fs = DirFs::new();
        fs.put("f.txt", "x x x\n");
        let missing = execute(
            &fs,
            "edit",
            "f.txt",
            &json!({"search": "y", "replace": "z"}),
        );
        assert!(missing.unwrap_err().contains("was not found"));
        let ambiguous = execute(
            &fs,
            "edit",
            "f.txt",
            &json!({"search": "x", "replace": "z"}),
        );
        assert!(ambiguous.unwrap_err().contains("matches 3 times"));
        assert_eq!(fs.get("f.txt").unwrap(), "x x x\n");

        let all = execute(
            &fs,
            "edit",
            "f.txt",
            &json!({"search": "x", "replace": "z", "replace_all": true}),
        )
        .unwrap();
        assert_eq!(all["replacements"], 3);
        assert_eq!(fs.get("f.txt").unwrap(), "z z z\n");
    }

    #[test]
    fn unified_diff_handles_creation_and_missing_trailing_newline() {
        assert_eq!(unified_diff("a", "a", "same", "same"), "");
        let created = unified_diff("/dev/null", "n.txt", "", "one\ntwo");
        assert_eq!(
            created,
            "--- /dev/null\n+++ b/n.txt\n@@ -0,0 +1,2 @@\n+one\n+two\n\\ No newline at end of file\n"
        );
    }

    #[test]
    fn glob_matching_rules() {
        assert!(glob_matches("*.rs", "src/deep/main.rs"));
        assert!(!glob_matches("*.rs", "src/main.rsx"));
        assert!(glob_matches("src/*.rs", "src/main.rs"));
        assert!(!glob_matches("src/*.rs", "src/deep/main.rs"));
        assert!(glob_matches("**/*.rs", "main.rs"));
        assert!(glob_matches("**/*.rs", "a/b/main.rs"));
        assert!(glob_matches("src/**/mod.rs", "src/mod.rs"));
        assert!(glob_matches("src/**/mod.rs", "src/a/b/mod.rs"));
        assert!(glob_matches("te?t.txt", "test.txt"));
        assert!(!glob_matches("docs/**", "src/a.rs"));
    }

    #[test]
    fn grep_returns_structured_matches_with_context() {
        let fs = DirFs::new();
        fs.put("src/a.rs", "fn main() {\n    let needle = 1;\n}\n");
        fs.put("src/b.txt", "NEEDLE here\n");
        fs.put("target/skip.rs", "needle\n");
        fs.put(".git/config", "needle\n");
        std::fs::write(fs.host("bin.dat"), [0xff, 0xfe, 0x00]).unwrap();

        let result = execute(
            &fs,
            "grep",
            ".",
            &json!({"pattern": "needle", "context": 1}),
        )
        .unwrap();
        assert_eq!(result["match_count"], 1);
        let hit = &result["matches"][0];
        assert_eq!(hit["path"], "src/a.rs");
        assert_eq!(hit["line"], 2);
        assert_eq!(hit["text"], "    let needle = 1;");
        assert_eq!(hit["before"], json!(["fn main() {"]));
        assert_eq!(hit["after"], json!(["}"]));
        assert_eq!(result["files_skipped"], 1, "binary file is skipped");
        assert_eq!(result["truncated"], false);

        let insensitive = execute(
            &fs,
            "grep",
            ".",
            &json!({"pattern": "needle", "case_insensitive": true, "glob": "*.txt"}),
        )
        .unwrap();
        assert_eq!(insensitive["match_count"], 1);
        assert_eq!(insensitive["matches"][0]["path"], "src/b.txt");
    }

    #[test]
    fn grep_bounds_results_and_rejects_bad_patterns() {
        let fs = DirFs::new();
        fs.put("many.txt", &"hit\n".repeat(50));
        let result = execute(
            &fs,
            "grep",
            ".",
            &json!({"pattern": "hit", "max_results": 5}),
        )
        .unwrap();
        assert_eq!(result["match_count"], 5);
        assert_eq!(result["truncated"], true);
        let error = execute(&fs, "grep", ".", &json!({"pattern": "("})).unwrap_err();
        assert!(error.contains("invalid regular expression"));
        // A single file is a valid search root.
        let single = execute(
            &fs,
            "grep",
            "many.txt",
            &json!({"pattern": "hit", "max_results": 1}),
        )
        .unwrap();
        assert_eq!(single["matches"][0]["path"], "many.txt");
    }

    #[cfg(unix)]
    #[test]
    fn walks_never_follow_symlinks() {
        let fs = DirFs::new();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "needle\n").unwrap();
        fs.put("inside.txt", "needle\n");
        std::os::unix::fs::symlink(outside.path(), fs.host("escape")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), fs.host("link.txt")).unwrap();

        let grep = execute(&fs, "grep", ".", &json!({"pattern": "needle"})).unwrap();
        assert_eq!(grep["match_count"], 1);
        assert_eq!(grep["matches"][0]["path"], "inside.txt");
        let glob = execute(&fs, "glob", ".", &json!({"pattern": "**/*.txt"})).unwrap();
        assert_eq!(glob["total_matches"], 1);
        assert_eq!(glob["files"][0]["path"], "inside.txt");
    }

    #[test]
    fn policy_denied_paths_are_invisible_to_search() {
        let mut fs = DirFs::new();
        fs.put("open.txt", "needle\n");
        fs.put("secrets/key.txt", "needle\n");
        fs.denied.push("secrets/".into());
        let grep = execute(&fs, "grep", ".", &json!({"pattern": "needle"})).unwrap();
        assert_eq!(grep["match_count"], 1);
        let glob = execute(&fs, "glob", ".", &json!({"pattern": "*.txt"})).unwrap();
        assert_eq!(glob["total_matches"], 1);
    }

    #[test]
    fn glob_sorts_newest_first_and_truncates() {
        let fs = DirFs::new();
        fs.put("old.rs", "");
        fs.put("new.rs", "");
        fs.put("notes.md", "");
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3_600);
        std::fs::File::options()
            .write(true)
            .open(fs.host("old.rs"))
            .unwrap()
            .set_modified(past)
            .unwrap();
        let result = execute(&fs, "glob", ".", &json!({"pattern": "*.rs"})).unwrap();
        assert_eq!(result["total_matches"], 2);
        assert_eq!(result["files"][0]["path"], "new.rs");
        assert_eq!(result["files"][1]["path"], "old.rs");
        let limited = execute(
            &fs,
            "glob",
            ".",
            &json!({"pattern": "*.rs", "max_results": 1}),
        )
        .unwrap();
        assert_eq!(limited["files"].as_array().unwrap().len(), 1);
        assert_eq!(limited["truncated"], true);
    }

    #[test]
    fn join_relative_rejects_escapes() {
        assert_eq!(join_relative(".", "a/./b.txt").unwrap(), "a/b.txt");
        assert_eq!(join_relative("src", "a.rs").unwrap(), "src/a.rs");
        for escape in [
            "../x",
            "a/../../x",
            "/etc/passwd",
            "C:\\x",
            "..\\x",
            "",
            ".",
        ] {
            assert!(
                join_relative(".", escape).is_err(),
                "{escape} must be rejected"
            );
        }
    }

    #[test]
    fn patch_applies_create_update_and_move_together() {
        let fs = DirFs::new();
        fs.put("a.txt", "alpha\n");
        fs.put("b.txt", "beta\n");
        let result = execute(
            &fs,
            "patch",
            ".",
            &json!({"operations": [
                {"op": "update", "path": "a.txt", "hunks": [{"search": "alpha", "replace": "ALPHA"}]},
                {"op": "create", "path": "new/c.txt", "content": "gamma\n"},
                {"op": "move", "path": "b.txt", "to": "moved/b.txt"}
            ]}),
        )
        .unwrap();
        assert_eq!(result["applied"], true);
        assert_eq!(result["files_changed"], 4);
        assert_eq!(fs.get("a.txt").unwrap(), "ALPHA\n");
        assert_eq!(fs.get("new/c.txt").unwrap(), "gamma\n");
        assert_eq!(fs.get("moved/b.txt").unwrap(), "beta\n");
        assert!(fs.get("b.txt").is_none());
        let diff = result["diff"].as_str().unwrap();
        assert!(diff.contains("--- /dev/null\n+++ b/new/c.txt"));
        assert!(diff.contains("-alpha\n+ALPHA\n"));
    }

    #[test]
    fn patch_validates_everything_before_writing() {
        let fs = DirFs::new();
        fs.put("a.txt", "alpha\n");
        let error = execute(
            &fs,
            "patch",
            ".",
            &json!({"operations": [
                {"op": "update", "path": "a.txt", "hunks": [{"search": "alpha", "replace": "x"}]},
                {"op": "update", "path": "missing.txt", "hunks": [{"search": "a", "replace": "b"}]}
            ]}),
        )
        .unwrap_err();
        assert!(error.contains("operation 2"), "{error}");
        assert_eq!(fs.get("a.txt").unwrap(), "alpha\n");

        for escape in ["../out.txt", "/abs.txt"] {
            let error = execute(
                &fs,
                "patch",
                ".",
                &json!({"operations": [{"op": "create", "path": escape, "content": "x"}]}),
            )
            .unwrap_err();
            assert!(error.contains("stay inside"), "{error}");
        }
    }

    #[test]
    fn patch_rejects_delete_and_points_to_delete_file() {
        let fs = DirFs::new();
        fs.put("a.txt", "alpha\n");
        let error = execute(
            &fs,
            "patch",
            ".",
            &json!({"operations": [
                {"op": "create", "path": "b.txt", "content": "x"},
                {"op": "delete", "path": "a.txt"}
            ]}),
        )
        .unwrap_err();
        assert!(error.contains("delete_file"), "{error}");
        assert!(fs.get("a.txt").is_some());
        assert!(
            fs.get("b.txt").is_none(),
            "nothing is written before rejection"
        );
    }

    #[test]
    fn patch_rolls_back_every_file_when_a_write_fails() {
        let fs = DirFs::new();
        fs.put("a.txt", "alpha\n");
        fs.put("z.txt", "zeta\n");
        *fs.fail_writes_to.borrow_mut() = Some("z.txt".into());
        let error = execute(
            &fs,
            "patch",
            ".",
            &json!({"operations": [
                {"op": "update", "path": "a.txt", "hunks": [{"search": "alpha", "replace": "CHANGED"}]},
                {"op": "create", "path": "made.txt", "content": "new"},
                {"op": "update", "path": "z.txt", "hunks": [{"search": "zeta", "replace": "CHANGED"}]}
            ]}),
        )
        .unwrap_err();
        assert!(error.contains("rolled back"), "{error}");
        *fs.fail_writes_to.borrow_mut() = None;
        assert_eq!(fs.get("a.txt").unwrap(), "alpha\n");
        assert_eq!(fs.get("z.txt").unwrap(), "zeta\n");
        assert!(fs.get("made.txt").is_none());
    }

    #[test]
    fn patch_respects_path_policy_and_dry_run() {
        let mut fs = DirFs::new();
        fs.put("a.txt", "alpha\n");
        fs.denied.push("secrets/".into());
        let error = execute(
            &fs,
            "patch",
            ".",
            &json!({"operations": [{"op": "create", "path": "secrets/k", "content": "x"}]}),
        )
        .unwrap_err();
        assert!(error.contains("policy denies"), "{error}");

        let preview = execute(
            &fs,
            "patch",
            ".",
            &json!({"dry_run": true, "operations": [
                {"op": "update", "path": "a.txt", "hunks": [{"search": "alpha", "replace": "beta"}]}
            ]}),
        )
        .unwrap();
        assert_eq!(preview["applied"], false);
        assert!(preview["diff"].as_str().unwrap().contains("+beta"));
        assert_eq!(fs.get("a.txt").unwrap(), "alpha\n");
    }
}
