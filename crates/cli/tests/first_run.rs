//! A first run with nothing configured must explain what to do, and must not
//! leave a data directory, database or agent row behind.

use std::process::{Command, Stdio};

#[test]
fn unconfigured_start_prints_guidance_and_creates_nothing() {
    let home = std::env::temp_dir().join(format!("starlings-first-run-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&home).expect("isolated home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_starlings"));
    command.args(["-c", "hello"]).stdin(Stdio::null());
    for key in [
        "HOME",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        command.env(key, &home);
    }
    // The default provider would become usable with a key from a developer shell.
    command.env_remove("AZURE_OPENAI_API_KEY");
    command.env_remove("STARLINGS_CONFIG");
    let output = command.output().expect("run starlings");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let entries: Vec<_> = std::fs::read_dir(&home)
        .expect("read isolated home")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .collect();
    let _ = std::fs::remove_dir_all(&home);

    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("no model provider is configured"),
        "{stderr}"
    );
    assert!(stderr.contains("docs/QUICKSTART.md"), "{stderr}");
    assert!(stderr.contains("config.toml"), "{stderr}");
    assert!(output.stdout.is_empty());
    assert!(entries.is_empty(), "first run left files: {entries:?}");
}

#[test]
fn relative_config_path_is_refused() {
    let output = Command::new(env!("CARGO_BIN_EXE_starlings"))
        .args(["-c", "hello"])
        .stdin(Stdio::null())
        .env("STARLINGS_CONFIG", "relative/config.toml")
        .output()
        .expect("run starlings");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("STARLINGS_CONFIG must be an absolute path"),
        "{stderr}"
    );
    assert!(output.stdout.is_empty());
}
