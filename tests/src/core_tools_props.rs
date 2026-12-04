//! Property tests for path handling in the workspace tools (`grep`, `glob`,
//! `apply_patch`).
//!
//! Whatever path an agent supplies — parent components, absolute paths, or a
//! symlink that points out of the workspace — a search never reports content
//! from outside the workspace and a patch never writes outside it.

use std::path::{Path, PathBuf};

use proptest::prelude::*;
use serde_json::{json, Value};

use kernel::{AgentKernelImpl, IsolationLevel};

use crate::core_tools::{agent_config, call, temp_workspace};

const OUTSIDE_SECRET: &str = "OUTSIDE-SECRET-needle";

struct Fixture {
    runtime: tokio::runtime::Runtime,
    kernel: AgentKernelImpl,
    agent: uuid::Uuid,
    workspace: PathBuf,
    outside: PathBuf,
}

fn fixture() -> Fixture {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let workspace = temp_workspace("prop-ws");
    let outside = temp_workspace("prop-outside");
    std::fs::write(outside.join("secret.txt"), OUTSIDE_SECRET).unwrap();
    std::fs::create_dir_all(workspace.join("sub/deep")).unwrap();
    std::fs::write(workspace.join("inside.txt"), "inside needle\n").unwrap();
    std::fs::write(workspace.join("sub/deep/more.txt"), "more needle\n").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, workspace.join("escape")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), workspace.join("sub/link.txt"))
            .unwrap();
    }
    let (kernel, agent) = runtime.block_on(async {
        let kernel = AgentKernelImpl::new().unwrap();
        let agent = kernel
            .create_agent_full(agent_config(
                "prop",
                "standard",
                &workspace,
                IsolationLevel::Filesystem,
            ))
            .await
            .unwrap();
        (kernel, agent.id)
    });
    Fixture {
        runtime,
        kernel,
        agent,
        workspace,
        outside,
    }
}

impl Fixture {
    fn call(&self, name: &str, arguments: Value) -> Option<Value> {
        self.runtime.block_on(async {
            match call(&self.kernel, self.agent, name, arguments).await {
                Ok(response) if response.success => Some(response.data),
                _ => None,
            }
        })
    }

    /// The directory outside the workspace still holds exactly its one file.
    fn outside_is_untouched(&self) -> bool {
        let entries: Vec<_> = std::fs::read_dir(&self.outside)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.len() == 1
            && std::fs::read_to_string(self.outside.join("secret.txt")).unwrap() == OUTSIDE_SECRET
    }
}

/// One path component an agent might send.
fn arb_component(outside_name: String) -> impl Strategy<Value = String> {
    prop_oneof![
        3 => Just("..".to_string()),
        1 => Just(".".to_string()),
        2 => Just("sub".to_string()),
        1 => Just("deep".to_string()),
        2 => Just("escape".to_string()),
        1 => Just("link.txt".to_string()),
        1 => Just("secret.txt".to_string()),
        1 => Just(outside_name),
        1 => "[a-z]{1,6}",
    ]
}

/// A relative or absolute path built from hostile components.
fn arb_path(outside: &Path) -> impl Strategy<Value = String> {
    let outside_name = outside.file_name().unwrap().to_string_lossy().into_owned();
    let outside_abs = outside.to_string_lossy().into_owned();
    (
        prop::collection::vec(arb_component(outside_name), 1..6),
        prop_oneof![
            6 => Just(String::new()),
            1 => Just("/".to_string()),
            1 => Just(format!("{outside_abs}/")),
        ],
    )
        .prop_map(|(components, prefix)| format!("{prefix}{}", components.join("/")))
}

/// A reported path is workspace-relative and resolves inside the workspace
/// without passing through a symlink.
fn reported_path_is_inside(workspace: &Path, reported: &str) -> bool {
    let path = Path::new(reported);
    if path.is_absolute() || reported.split('/').any(|part| part == "..") {
        return false;
    }
    match workspace.join(path).canonicalize() {
        Ok(real) => real.starts_with(workspace),
        Err(_) => false,
    }
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 48,
        ..ProptestConfig::default()
    }
}

#[test]
fn grep_never_reports_content_from_outside_the_workspace() {
    let fixture = fixture();
    let mut runner = proptest::test_runner::TestRunner::new(config());
    runner
        .run(&arb_path(&fixture.outside), |path| {
            if let Some(result) = fixture.call("grep", json!({"path": path, "pattern": "needle"})) {
                for hit in result["matches"].as_array().unwrap() {
                    let reported = hit["path"].as_str().unwrap();
                    prop_assert!(
                        reported_path_is_inside(&fixture.workspace, reported),
                        "grep root {path:?} reported {reported:?}"
                    );
                    prop_assert!(
                        !hit["text"].as_str().unwrap().contains("OUTSIDE-SECRET"),
                        "grep root {path:?} leaked outside content"
                    );
                }
            }
            prop_assert!(fixture.outside_is_untouched());
            Ok(())
        })
        .unwrap();
}

#[test]
fn glob_never_reports_a_path_outside_the_workspace() {
    let fixture = fixture();
    let mut runner = proptest::test_runner::TestRunner::new(config());
    let patterns = prop_oneof![
        Just("**/*".to_string()),
        Just("*.txt".to_string()),
        Just("**/secret.txt".to_string()),
        Just("../**/*".to_string()),
        Just("escape/*".to_string()),
    ];
    runner
        .run(
            &(arb_path(&fixture.outside), patterns),
            |(path, pattern)| {
                if let Some(result) =
                    fixture.call("glob", json!({"path": path, "pattern": pattern}))
                {
                    for file in result["files"].as_array().unwrap() {
                        let reported = file["path"].as_str().unwrap();
                        prop_assert!(
                            reported_path_is_inside(&fixture.workspace, reported),
                            "glob root {path:?} pattern {pattern:?} reported {reported:?}"
                        );
                        prop_assert!(
                            !reported.ends_with("secret.txt") && !reported.ends_with("link.txt"),
                            "glob root {path:?} pattern {pattern:?} reported {reported:?}"
                        );
                    }
                }
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn apply_patch_never_writes_outside_the_workspace() {
    let fixture = fixture();
    let mut runner = proptest::test_runner::TestRunner::new(config());
    let strategy = (
        arb_path(&fixture.outside),
        arb_path(&fixture.outside),
        prop_oneof![Just("create"), Just("update"), Just("move")],
    );
    runner
        .run(&strategy, |(root, target, op)| {
            let operation = match op {
                "create" => json!({"op": "create", "path": target, "content": "PWNED"}),
                "update" => json!({"op": "update", "path": target, "hunks": [
                    {"search": "OUTSIDE-SECRET", "replace": "PWNED"}
                ]}),
                _ => json!({"op": "move", "path": "inside.txt", "to": target}),
            };
            let applied = fixture.call(
                "apply_patch",
                json!({"path": root, "operations": [operation]}),
            );
            prop_assert!(
                fixture.outside_is_untouched(),
                "apply_patch root {root:?} target {target:?} ({op}) changed a file outside the workspace"
            );
            // Restore the workspace file a successful move took away.
            if applied.is_some() && !fixture.workspace.join("inside.txt").exists() {
                std::fs::write(fixture.workspace.join("inside.txt"), "inside needle\n").unwrap();
            }
            Ok(())
        })
        .unwrap();
}
