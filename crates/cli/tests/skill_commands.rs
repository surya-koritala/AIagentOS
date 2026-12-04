//! `starlingsctl skill ...` round trip against a private data directory.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/skills/changelog-entry"
);

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("starlingsctl-skills-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create skill command temp directory");
        Self(path)
    }

    fn join(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(home: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_starlingsctl"))
        .arg("skill")
        .args(arguments)
        // Keep the user's own configuration out of the test.
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env_remove("STARLINGS_CONFIG")
        .output()
        .expect("run starlingsctl")
}

fn ok(home: &Path, arguments: &[&str]) -> Value {
    let output = run(home, arguments);
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn fails(home: &Path, arguments: &[&str]) -> String {
    let output = run(home, arguments);
    assert!(!output.status.success(), "{arguments:?} should fail");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn pack_verify_install_list_show_remove_round_trip() {
    let temp = TempDirectory::new();
    let home = temp.0.clone();
    let data = temp.join("data-dir");
    let private = temp.join("acme.pk8");
    let public = temp.join("acme.pub");
    let archive = temp.join("changelog-entry.skill.agent");

    ok(&home, &["keygen", "acme", "acme-2026", &private, &public]);

    // Packing always signs.
    let unsigned = fails(&home, &["pack", EXAMPLE, "--out", &archive]);
    assert!(unsigned.contains("always signed"), "{unsigned}");
    let packed = ok(
        &home,
        &[
            "pack",
            EXAMPLE,
            "--key",
            &private,
            "--publisher",
            "acme",
            "--key-id",
            "acme-2026",
            "--out",
            &archive,
        ],
    );
    assert_eq!(packed["name"], "changelog-entry");
    assert_eq!(packed["version"], "1.0.0");
    assert_eq!(packed["declared"]["runs_scripts"], true);
    // Declared tools, narrowed by `allowed-tools: Read, Grep, Edit, Bash`.
    assert_eq!(
        packed["declared"]["tools"],
        serde_json::json!(["edit_file", "run_command"])
    );

    // Verify against the key file, with nothing installed.
    let verified = ok(&home, &["verify", &archive, "--public-key", &public]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["signer"], "acme-2026 (acme)");
    assert_eq!(verified["digest"], packed["digest"]);

    // The store does not trust the key yet.
    let untrusted = fails(&home, &["verify", &archive, "--data-dir", &data]);
    assert!(untrusted.contains("not trusted"), "{untrusted}");
    ok(
        &home,
        &[
            "trust-key",
            "acme",
            "acme-2026",
            &public,
            "--data-dir",
            &data,
        ],
    );
    ok(&home, &["verify", &archive, "--data-dir", &data]);

    // A modified archive is refused by verify and by install.
    let tampered = temp.join("tampered.skill.agent");
    let mut bytes = std::fs::read(&archive).unwrap();
    let last = bytes.len() - 20;
    bytes[last] ^= 0x01;
    std::fs::write(&tampered, bytes).unwrap();
    fails(&home, &["verify", &tampered, "--public-key", &public]);
    let refused = fails(&home, &["install", &tampered, "--data-dir", &data]);
    assert!(refused.contains("integrity"), "{refused}");

    let installed = ok(&home, &["install", &archive, "--data-dir", &data]);
    assert_eq!(installed["signer"], "acme-2026 (acme)");
    assert_eq!(installed["trust"], "trusted");
    assert_eq!(installed["enabled"], true);
    assert!(installed.get("warning").is_none());

    let listed = ok(&home, &["list", "--data-dir", &data]);
    let skills = listed["skills"].as_array().unwrap();
    assert_eq!(skills.len(), 1);
    assert_eq!(skills[0]["name"], "changelog-entry");
    assert_eq!(skills[0]["scope"], "global");

    let shown = ok(&home, &["show", "changelog-entry", "--data-dir", &data]);
    assert!(shown["body"]
        .as_str()
        .unwrap()
        .starts_with("# Add a changelog entry"));
    assert_eq!(shown["digest"], packed["digest"]);
    assert_eq!(shown["files"].as_array().unwrap().len(), 2);

    // A signed skill can be exported again, unchanged.
    let exported = temp.join("exported.skill.agent");
    ok(
        &home,
        &["export", "changelog-entry", &exported, "--data-dir", &data],
    );
    assert_eq!(
        std::fs::read(&exported).unwrap(),
        std::fs::read(&archive).unwrap()
    );

    let disabled = ok(&home, &["disable", "changelog-entry", "--data-dir", &data]);
    assert_eq!(disabled["enabled"], false);
    ok(&home, &["enable", "changelog-entry", "--data-dir", &data]);

    let removed = ok(&home, &["remove", "changelog-entry", "--data-dir", &data]);
    assert_eq!(removed["removed"], true);
    let listed = ok(&home, &["list", "--data-dir", &data]);
    assert!(listed["skills"].as_array().unwrap().is_empty());
    let missing = fails(&home, &["show", "changelog-entry", "--data-dir", &data]);
    assert!(missing.contains("not found"), "{missing}");
}

#[test]
fn an_unsigned_directory_installs_as_a_marked_local_skill() {
    let temp = TempDirectory::new();
    let home = temp.0.clone();
    let data = temp.join("data-dir");

    let installed = ok(&home, &["install", EXAMPLE, "--data-dir", &data]);
    assert_eq!(installed["signer"], "unsigned");
    assert_eq!(installed["signed"], false);
    assert_eq!(installed["trust"], "untrusted");
    assert!(installed["warning"].as_str().unwrap().contains("unsigned"));

    let listed = ok(&home, &["list", "--data-dir", &data]);
    assert_eq!(listed["skills"][0]["signer"], "unsigned");
    assert_eq!(listed["skills"][0]["trust"], "untrusted");

    // Sharing needs a signature.
    let out = temp.join("out.skill.agent");
    let refused = fails(
        &home,
        &["export", "changelog-entry", &out, "--data-dir", &data],
    );
    assert!(refused.contains("unsigned"), "{refused}");
    assert!(!Path::new(&out).exists());

    // The user can stand behind it; it stays unsigned.
    let trusted = ok(&home, &["trust", "changelog-entry", "--data-dir", &data]);
    assert_eq!(trusted["trust"], "trusted");
    assert_eq!(trusted["signer"], "unsigned");

    // An archive from a signer the store does not know installs the same way.
    let private = temp.join("stranger.pk8");
    let public = temp.join("stranger.pub");
    let archive = temp.join("stranger.skill.agent");
    ok(
        &home,
        &["keygen", "stranger", "stranger-1", &private, &public],
    );
    ok(
        &home,
        &[
            "pack",
            EXAMPLE,
            "--key",
            &private,
            "--publisher",
            "stranger",
            "--key-id",
            "stranger-1",
            "--out",
            &archive,
        ],
    );
    let installed = ok(
        &home,
        &[
            "install",
            &archive,
            "--scope",
            "project:demo",
            "--data-dir",
            &data,
        ],
    );
    assert_eq!(installed["signer"], "unsigned");
    assert_eq!(installed["trust"], "untrusted");
    assert_eq!(installed["claimed_signer"]["key_id"], "stranger-1");
    assert_eq!(installed["claimed_signer"]["verified"], false);
    assert_eq!(installed["scope"], "project:demo");

    // Two scopes now hold the name, so the scope must be given.
    let ambiguous = fails(&home, &["show", "changelog-entry", "--data-dir", &data]);
    assert!(ambiguous.contains("ambiguous"), "{ambiguous}");
    ok(
        &home,
        &[
            "remove",
            "changelog-entry",
            "--scope",
            "project:demo",
            "--data-dir",
            &data,
        ],
    );
}

#[cfg(unix)]
#[test]
fn a_directory_with_a_symlink_or_no_skill_md_is_refused() {
    let temp = TempDirectory::new();
    let home = temp.0.clone();
    let data = temp.join("data-dir");
    let skill = temp.0.join("linked");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: linked\ndescription: d\n---\nbody\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("/etc/hostname", skill.join("host.txt")).unwrap();
    let refused = fails(
        &home,
        &["install", &skill.to_string_lossy(), "--data-dir", &data],
    );
    assert!(refused.contains("symbolic links"), "{refused}");

    let empty = temp.0.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let refused = fails(
        &home,
        &["install", &empty.to_string_lossy(), "--data-dir", &data],
    );
    assert!(refused.contains("SKILL.md"), "{refused}");
}
