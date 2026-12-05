//! Project instruction files: `AGENTS.md`, with `CLAUDE.md` as the fallback.
//!
//! Repositories carry guidance for coding agents in these files. They are
//! read from the workspace root (the nearest enclosing directory with a
//! `.git` entry) down to the working directory, one file per directory,
//! outermost first so the nearest, most specific file comes last. The kernel
//! renders them as one bounded block of the system prompt
//! ([`kernel::execution::ProjectInstructions`]); the block is guidance, never
//! authority, and the syscall gate never reads it.

use std::path::{Path, PathBuf};

use kernel::execution::{ProjectInstructionSource, ProjectInstructions};

/// File names read in each directory, in order of preference: the first one
/// present is used and the others in that directory are ignored.
pub const INSTRUCTION_FILE_NAMES: [&str; 2] = ["AGENTS.md", "CLAUDE.md"];

/// Files larger than this are skipped rather than read.
pub const MAX_INSTRUCTION_FILE_BYTES: u64 = 1024 * 1024;

/// The workspace root for `working_dir`: the nearest directory at or above it
/// that holds a `.git` entry, or `working_dir` itself when there is none.
pub fn workspace_root(working_dir: &Path) -> PathBuf {
    working_dir
        .ancestors()
        .find(|directory| directory.join(".git").exists())
        .unwrap_or(working_dir)
        .to_path_buf()
}

/// The instruction files from `root` down to `working_dir`, outermost
/// first. A `working_dir` outside `root` reads only `working_dir`. A file
/// whose real path leaves `root` (a symbolic link out of the workspace), one
/// that is not a regular file, one larger than
/// [`MAX_INSTRUCTION_FILE_BYTES`] or one that cannot be read is skipped with
/// a warning.
pub fn discover(root: &Path, working_dir: &Path) -> Vec<ProjectInstructionSource> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let working_dir = working_dir
        .canonicalize()
        .unwrap_or_else(|_| working_dir.to_path_buf());
    let (base, directories): (PathBuf, Vec<PathBuf>) = match working_dir.strip_prefix(&root) {
        Ok(relative) => {
            let mut directories = vec![root.clone()];
            let mut current = root.clone();
            for component in relative.components() {
                current.push(component);
                directories.push(current.clone());
            }
            (root.clone(), directories)
        }
        Err(_) => (working_dir.clone(), vec![working_dir.clone()]),
    };
    let mut sources = Vec::new();
    for directory in directories {
        for name in INSTRUCTION_FILE_NAMES {
            let path = directory.join(name);
            if !path.exists() {
                continue;
            }
            if let Some(source) = read_source(&base, &path) {
                sources.push(source);
            }
            // The first name present wins, readable or not.
            break;
        }
    }
    sources
}

fn read_source(base: &Path, path: &Path) -> Option<ProjectInstructionSource> {
    let skip = |reason: &str| {
        tracing::warn!(path = %path.display(), "project instruction file skipped: {reason}");
        None
    };
    let Ok(real) = path.canonicalize() else {
        return skip("its path cannot be resolved");
    };
    if !real.starts_with(base) {
        return skip("it resolves outside the workspace");
    }
    let Ok(metadata) = std::fs::metadata(&real) else {
        return skip("its metadata cannot be read");
    };
    if !metadata.is_file() {
        return skip("it is not a regular file");
    }
    if metadata.len() > MAX_INSTRUCTION_FILE_BYTES {
        return skip("it is larger than 1 MiB");
    }
    let Ok(content) = std::fs::read(&real) else {
        return skip("it cannot be read");
    };
    let relative = path.strip_prefix(base).unwrap_or(path);
    let display = relative
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    Some(ProjectInstructionSource {
        path: display,
        content,
    })
}

/// Project guidance for an agent working in `working_dir`, bounded to
/// `max_bytes` of file text; `None` when no instruction file was found.
pub fn load(working_dir: &Path, max_bytes: usize) -> Option<ProjectInstructions> {
    let root = workspace_root(working_dir);
    ProjectInstructions::from_sources(discover(&root, working_dir), max_bytes)
}

/// One line per loaded file for a terminal: path, size, digest prefix and
/// whether it was cut to fit.
pub fn describe(instructions: &ProjectInstructions) -> Vec<String> {
    instructions
        .files
        .iter()
        .map(|file| {
            let digest = file.digest.strip_prefix("sha256:").unwrap_or(&file.digest);
            let short = &digest[..digest.len().min(12)];
            if file.truncated {
                format!(
                    "{} ({} of {} bytes, truncated, sha256:{short})",
                    file.path, file.included_bytes, file.bytes
                )
            } else {
                format!("{} ({} bytes, sha256:{short})", file.path, file.bytes)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn files_are_read_from_the_root_down_with_agents_md_preferred() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        write(&root.join("AGENTS.md"), "root agents");
        write(&root.join("CLAUDE.md"), "root claude (ignored)");
        write(&root.join("crates/CLAUDE.md"), "crates claude");
        write(&root.join("crates/kernel/AGENTS.md"), "kernel agents");
        let working = root.join("crates/kernel/src");
        std::fs::create_dir_all(&working).unwrap();

        assert_eq!(workspace_root(&working), root);
        let sources = discover(root, &working);
        let paths: Vec<&str> = sources.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(
            paths,
            ["AGENTS.md", "crates/CLAUDE.md", "crates/kernel/AGENTS.md"]
        );
        assert_eq!(sources[0].content, b"root agents");

        let instructions = load(&working, 1024).unwrap();
        assert_eq!(instructions.files.len(), 3);
        let nearest = instructions.text.find("kernel agents").unwrap();
        let outer = instructions.text.find("root agents").unwrap();
        assert!(outer < nearest, "the nearest file comes last");
        assert!(!instructions.text.contains("ignored"));
        assert!(instructions.text.contains("not authority"));
        assert_eq!(
            instructions.files[0].digest,
            crate::digest(b"root agents"),
            "the digest is of the file as read"
        );
    }

    #[test]
    fn the_total_is_bounded_and_outer_files_are_cut_first() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        write(&root.join("AGENTS.md"), &"o".repeat(100));
        write(&root.join("sub/AGENTS.md"), &"n".repeat(60));
        let instructions = load(&root.join("sub"), 80).unwrap();
        let outer = &instructions.files[0];
        let nearest = &instructions.files[1];
        assert!(!nearest.truncated);
        assert_eq!(nearest.included_bytes, 60);
        assert!(outer.truncated);
        assert_eq!(outer.included_bytes, 20);
        assert_eq!(outer.bytes, 100);
        assert!(instructions.text.contains("[truncated: 20 of 100 bytes"));
        let lines = describe(&instructions);
        assert!(lines[0].contains("truncated"), "{lines:?}");
    }

    #[test]
    fn no_files_means_no_instructions_and_outside_dirs_read_only_themselves() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load(dir.path(), 1024).is_none());
        let other = tempfile::tempdir().unwrap();
        write(&other.path().join("CLAUDE.md"), "fallback");
        let sources = discover(dir.path(), other.path());
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].path, "CLAUDE.md");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_workspace_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        write(&outside.path().join("secret.md"), "secret");
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.md"),
            dir.path().join("AGENTS.md"),
        )
        .unwrap();
        assert!(load(dir.path(), 1024).is_none());
    }
}
