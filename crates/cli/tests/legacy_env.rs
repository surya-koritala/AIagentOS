//! Pre-rename environment variable names still reach `starlings-server`.
//!
//! The server reads `STARLINGS_SERVER_*` and falls back to the old
//! `AGENT_SERVER_*` names with a deprecation warning; the new name wins when
//! both are set. Every case here fails during argument validation, before the
//! server opens a database or a socket.

use std::process::{Command, Output};

const SERVER: &str = env!("CARGO_BIN_EXE_starlings-server");

fn run_server(env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(SERVER);
    for (key, _) in std::env::vars() {
        if key.starts_with("STARLINGS_") || key.starts_with("AGENT_") || key.starts_with("AGENTOS_")
        {
            command.env_remove(key);
        }
    }
    command.env_remove("LOG_FORMAT");
    command.envs(env.iter().copied());
    command
        .output()
        .unwrap_or_else(|error| panic!("run starlings-server: {error}"))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn legacy_server_config_name_is_read_with_a_deprecation_warning() {
    let output = run_server(&[("AGENT_SERVER_CONFIG", "relative/config.toml")]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(
        err.contains("STARLINGS_SERVER_CONFIG must be an absolute path"),
        "the old name's value must be validated as the new setting: {err}"
    );
    assert_eq!(
        err.matches("AGENT_SERVER_CONFIG is deprecated").count(),
        1,
        "exactly one deprecation warning: {err}"
    );
}

#[test]
fn new_server_name_wins_and_the_old_one_is_reported_as_ignored() {
    let output = run_server(&[
        ("STARLINGS_SERVER_CONFIG", "relative/new.toml"),
        ("AGENT_SERVER_CONFIG", "relative/old.toml"),
        ("STARLINGS_SERVER_TLS_CERT", "cert.pem"),
        ("AGENT_SERVER_TLS_CERT", "old-cert.pem"),
        ("AGENT_SERVER_TLS_KEY", "key.pem"),
    ]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(
        err.contains("AGENT_SERVER_TLS_CERT is ignored because STARLINGS_SERVER_TLS_CERT is set")
    );
    // The key only exists under the old name, so it is used: cert and key
    // are both present and the TLS pairing check passes.
    assert!(err.contains("AGENT_SERVER_TLS_KEY is deprecated"), "{err}");
    assert!(!err.contains("must be set together"), "{err}");
    assert!(err.contains("AGENT_SERVER_CONFIG is ignored"), "{err}");
    assert!(err.contains("STARLINGS_SERVER_CONFIG must be an absolute path"));
}

#[test]
fn legacy_tls_half_pair_is_still_refused() {
    let output = run_server(&[("AGENT_SERVER_TLS_CERT", "cert.pem")]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(err.contains("must be set together"), "{err}");
    assert_eq!(
        err.matches("AGENT_SERVER_TLS_CERT is deprecated").count(),
        1
    );
}

#[test]
fn current_names_alone_print_no_deprecation_warning() {
    let output = run_server(&[("STARLINGS_SERVER_CONFIG", "relative/config.toml")]);
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(1), "{err}");
    assert!(
        !err.contains("deprecated") && !err.contains("ignored"),
        "{err}"
    );
}
