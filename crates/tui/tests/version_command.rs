use std::process::Command;

#[test]
fn shipped_tui_reports_the_exact_build_version_without_connecting() {
    for flag in ["--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_starlings-tui"))
            .arg(flag)
            .output()
            .unwrap_or_else(|error| panic!("run starlings-tui {flag}: {error}"));
        assert!(
            output.status.success(),
            "starlings-tui {flag} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8(output.stdout).expect("version output is UTF-8"),
            format!("starlings-tui {}\n", env!("CARGO_PKG_VERSION"))
        );
        assert!(
            output.stderr.is_empty(),
            "starlings-tui {flag} wrote unexpected stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
