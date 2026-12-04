//! Desktop control against a real accessibility bus.
//!
//! Built only with the `desktop` feature. Each test starts the real
//! `starlings-desktop-helper` in an **isolated session** (a private Xvfb
//! display and a private D-Bus session bus, started by
//! `kernel::desktop::helper::HelperLauncher`), starts a small GTK 3
//! application inside that session, and drives it through the kernel's
//! `ui_*` tools: list applications, read the tree, press a button, set
//! text, and verify by re-reading.
//!
//! Requirements, all checked at run time; when one is missing the test
//! prints the reason and returns:
//!
//! * the helper binary — `cargo build -p starlings-resources --features
//!   desktop` (or `STARLINGS_DESKTOP_HELPER`);
//! * `Xvfb` and `dbus-daemon` on `PATH`;
//! * the AT-SPI bus and registry (`at-spi2-core`);
//! * a Python with PyGObject and GTK 3 (`python3-gi`, `gir1.2-gtk-3.0`),
//!   plus the ATK bridge (`libatk-adaptor` / `libatk-bridge2.0-0`).

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use kernel::desktop::helper::HelperLauncher;
use kernel::desktop::{DesktopSessionMode, DesktopSettings, UNTRUSTED_SCREEN_CONTENT};
use kernel::tools::ApprovalPolicy;
use kernel::AgentKernelImpl;

use crate::browser_control::{agent_config, call, ref_of};
use crate::desktop_control::kernel_allowing_desktop;

const APP_NAME: &str = "kestrel-notes";
const APP: &str = r#"
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib
GLib.set_prgname("kestrel-notes")
w = Gtk.Window(title="Kestrel Notes")
w.set_default_size(360, 260)
box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
entry = Gtk.Entry(); entry.get_accessible().set_name("Note")
secret = Gtk.Entry(); secret.set_visibility(False); secret.get_accessible().set_name("Secret")
label = Gtk.Label(label="count: 0")
n = [0]
def clicked(_b):
    n[0] += 1; label.set_text("count: %d" % n[0])
def wiped(_b):
    label.set_text("wiped")
btn = Gtk.Button(label="Increment"); btn.connect("clicked", clicked)
wipe = Gtk.Button(label="Delete everything"); wipe.connect("clicked", wiped)
for x in (entry, secret, btn, wipe, label): box.add(x)
w.add(box); w.connect("destroy", Gtk.main_quit); w.show_all(); Gtk.main()
"#;

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| directory.join(program).is_file())
    })
}

fn helper() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(kernel::desktop::DESKTOP_HELPER_ENV) {
        return Some(PathBuf::from(path)).filter(|path| path.is_file());
    }
    // target/<profile>/deps/integration_tests-… → target/<profile>/
    let profile = std::env::current_exe()
        .ok()?
        .parent()?
        .parent()?
        .to_path_buf();
    Some(profile.join(kernel::desktop::DESKTOP_HELPER_BINARY)).filter(|path| path.is_file())
}

/// A Python interpreter that can import GTK 3 through PyGObject.
fn python() -> Option<&'static str> {
    [
        "python3",
        "/usr/bin/python3",
        "/usr/bin/python3.12",
        "/usr/bin/python3.11",
    ]
    .into_iter()
    .find(|python| {
        std::process::Command::new(python)
            .args(["-c", "import gi; gi.require_version('Gtk', '3.0')"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    })
}

struct Rig {
    kernel: AgentKernelImpl,
    agent: uuid::Uuid,
    launcher: Arc<HelperLauncher>,
    app: tokio::process::Child,
    window: String,
    _directory: PathBuf,
}

/// Start the isolated session and the test application, or print why not.
async fn rig(test: &str) -> Option<Rig> {
    let skip = |reason: &str| {
        eprintln!("SKIPPED {test}: {reason}");
        None
    };
    let Some(helper) = helper() else {
        return skip(
            "the helper binary is not built (cargo build -p starlings-resources --features desktop)",
        );
    };
    for program in ["Xvfb", "dbus-daemon"] {
        if !on_path(program) {
            return skip(&format!("`{program}` is not on PATH"));
        }
    }
    let Some(python) = python() else {
        return skip("no Python with PyGObject and GTK 3 was found");
    };

    let launcher = Arc::new(HelperLauncher::new(Some(helper)));
    let kernel = kernel_allowing_desktop();
    kernel.configure_desktop(DesktopSettings {
        enabled: true,
        session: DesktopSessionMode::Isolated,
        allowed_apps: vec![APP_NAME.into()],
        raw_input: true,
        ..DesktopSettings::default()
    });
    kernel.install_desktop_driver(launcher.clone());
    // Deliberately unattended: an isolated session is what such a run may use.
    kernel.set_desktop_attended(false);
    let agent = kernel
        .create_agent_full(agent_config("desktop", "standard"))
        .await
        .expect("agent")
        .id;

    // The first call starts Xvfb, the session bus and the helper, and makes
    // the helper connect to the accessibility bus (starting its registry).
    if let Err(error) = call(&kernel, agent, "ui_apps", serde_json::json!({})).await {
        kernel.desktop_stop("test setup failed").await;
        return skip(&format!("the accessibility session did not start: {error}"));
    }
    let environment = launcher
        .isolated_environment()
        .await
        .expect("an isolated session is running");
    let directory = std::env::temp_dir().join(format!("starlings-atspi-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let script = directory.join("app.py");
    std::fs::write(&script, APP).unwrap();
    let mut app = tokio::process::Command::new(python)
        .arg(&script)
        .env_remove("WAYLAND_DISPLAY")
        .envs(environment)
        .env("GDK_BACKEND", "x11")
        .env("GTK_MODULES", "gail:atk-bridge")
        .env("NO_AT_BRIDGE", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(
            std::fs::File::create(directory.join("app.err"))
                .map_or_else(|_| Stdio::null(), Stdio::from),
        )
        .kill_on_drop(true)
        .spawn()
        .expect("start the test application");

    let mut window = None;
    let mut seen = serde_json::Value::Null;
    for _ in 0..80 {
        let apps = call(&kernel, agent, "ui_apps", serde_json::json!({}))
            .await
            .expect("ui_apps");
        seen = apps["not_controllable"].clone();
        window = apps["windows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|window| window["title"] == "Kestrel Notes")
            .map(|window| window["window"].as_str().unwrap().to_string());
        if window.is_some() || app.try_wait().ok().flatten().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let Some(window) = window else {
        let _ = app.start_kill();
        kernel.desktop_stop("test setup failed").await;
        return skip(&format!(
            "the GTK test application did not appear on the accessibility bus (is the ATK bridge installed?); other applications seen: {seen}"
        ));
    };
    Some(Rig {
        kernel,
        agent,
        launcher,
        app,
        window,
        _directory: directory,
    })
}

impl Rig {
    async fn tree(&self) -> serde_json::Value {
        call(
            &self.kernel,
            self.agent,
            "ui_tree",
            serde_json::json!({"window": self.window}),
        )
        .await
        .expect("ui_tree")
    }

    /// Re-read the tree until its outline contains `needle`.
    async fn tree_with(&self, needle: &str) -> serde_json::Value {
        let mut last = serde_json::Value::Null;
        for _ in 0..40 {
            last = self.tree().await;
            if last["outline"].as_str().unwrap().contains(needle) {
                return last;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("`{needle}` never appeared in:\n{}", last["outline"]);
    }

    async fn finish(mut self) {
        let _ = self.app.start_kill();
        self.kernel.desktop_stop("test finished").await;
    }
}

fn alive(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_application_is_listed_read_and_driven_through_accessibility() {
    let Some(rig) = rig("a_real_application_is_listed_read_and_driven_through_accessibility").await
    else {
        return;
    };
    let (kernel, agent) = (&rig.kernel, rig.agent);

    // List applications.
    let apps = call(kernel, agent, "ui_apps", serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(apps["trust"], UNTRUSTED_SCREEN_CONTENT);
    let listed = apps["windows"].as_array().unwrap();
    assert_eq!(listed.len(), 1, "{apps}");
    assert_eq!(listed[0]["app"], APP_NAME);
    assert_eq!(listed[0]["role"], "frame");
    assert!(listed[0]["pid"].as_u64().unwrap() > 0);
    assert!(listed[0]["width"].as_u64().unwrap() > 0);

    // Read the tree.
    let tree = rig.tree().await;
    let outline = tree["outline"].as_str().unwrap();
    println!("{outline}");
    assert_eq!(tree["app"], APP_NAME);
    let increment = ref_of(&tree, "push button", "Increment");
    let note = ref_of(&tree, "text", "Note");
    let secret = ref_of(&tree, "password text", "Secret");
    assert!(outline.contains("- label \"count: 0\""), "{outline}");
    assert!(outline.contains("value=(hidden)"), "{outline}");

    // Press a button; verify by re-reading.
    let pressed = call(
        kernel,
        agent,
        "ui_act",
        serde_json::json!({"ref": increment, "action": "press"}),
    )
    .await
    .unwrap();
    assert_eq!(pressed["action_class"], "input");
    assert_eq!(pressed["element"]["app"], APP_NAME);
    assert_eq!(pressed["element"]["name"], "Increment");
    let tree = rig.tree_with("count: 1").await;
    // Refs of elements that still exist are unchanged.
    assert_eq!(ref_of(&tree, "push button", "Increment"), increment);

    // Set text; verify by re-reading and by ui_read.
    call(
        kernel,
        agent,
        "ui_act",
        serde_json::json!({"ref": note, "action": "set_value", "value": "hello from the kernel"}),
    )
    .await
    .unwrap();
    rig.tree_with("value=\"hello from the kernel\"").await;
    let read = call(kernel, agent, "ui_read", serde_json::json!({"ref": note}))
        .await
        .unwrap();
    assert_eq!(read["text"], "hello from the kernel");
    assert_eq!(read["trust"], UNTRUSTED_SCREEN_CONTENT);

    // A password field: never read, and entering text needs approval.
    let error = call(kernel, agent, "ui_read", serde_json::json!({"ref": secret}))
        .await
        .unwrap_err();
    assert!(error.contains("never read"), "{error}");
    let entry = serde_json::json!({"ref": secret, "action": "set_value", "value": "s3cret-value"});
    let denied = call(kernel, agent, "ui_act", entry.clone())
        .await
        .unwrap_err();
    assert!(denied.contains("requires User approval"), "{denied}");
    kernel
        .approve_tool_call(agent, "ui_act", &entry, ApprovalPolicy::User)
        .unwrap();
    let typed = call(kernel, agent, "ui_act", entry).await.unwrap();
    assert_eq!(typed["action_class"], "secret_entry");
    let tree = rig.tree().await;
    assert!(!tree.to_string().contains("s3cret-value"));

    // A destructive button: approval, bound to this element, single use.
    let wipe = serde_json::json!({
        "ref": ref_of(&tree, "push button", "Delete everything"), "action": "press"
    });
    let denied = call(kernel, agent, "ui_act", wipe.clone())
        .await
        .unwrap_err();
    assert!(denied.contains("requires User approval"), "{denied}");
    rig.tree_with("count: 1").await;
    kernel
        .approve_tool_call(agent, "ui_act", &wipe, ApprovalPolicy::User)
        .unwrap();
    call(kernel, agent, "ui_act", wipe.clone()).await.unwrap();
    rig.tree_with("- label \"wiped\"").await;
    assert!(call(kernel, agent, "ui_act", wipe).await.is_err());

    // A screenshot of the window from the X server.
    let shot = call(
        kernel,
        agent,
        "ui_screenshot",
        serde_json::json!({"window": rig.window}),
    )
    .await
    .unwrap();
    assert_eq!(shot["media_type"], "image/png");
    assert!(shot["width"].as_u64().unwrap() >= 100, "{shot}");
    assert!(shot["bytes"].as_u64().unwrap() > 100, "{shot}");
    assert!(kernel
        .attachments()
        .owns(agent, shot["image"]["data_ref"].as_str().unwrap()));

    rig.finish().await;
}

/// Raw input in the isolated X session: focus the window, click a point
/// that resolves to a named element, type into the focused field.
#[tokio::test(flavor = "multi_thread")]
async fn raw_input_reaches_the_focused_window_of_the_isolated_session() {
    let Some(rig) = rig("raw_input_reaches_the_focused_window_of_the_isolated_session").await
    else {
        return;
    };
    let (kernel, agent) = (&rig.kernel, rig.agent);
    call(
        kernel,
        agent,
        "ui_focus",
        serde_json::json!({"window": rig.window}),
    )
    .await
    .expect("ui_focus");
    let tree = rig.tree().await;
    assert_eq!(tree["focused"], true, "{tree}");

    // The centre of the Increment button, from a region the kernel reports.
    let increment = serde_json::json!({
        "ref": ref_of(&tree, "push button", "Increment"), "action": "press"
    });
    let region = kernel
        .desktop_action_preview(agent, "ui_act", &increment)
        .unwrap()["element"]["region"]
        .clone();
    let x = region["x"].as_i64().unwrap() + region["w"].as_i64().unwrap() / 2;
    let y = region["y"].as_i64().unwrap() + region["h"].as_i64().unwrap() / 2;
    let click = serde_json::json!({"window": rig.window, "x": x, "y": y});
    let preview = kernel
        .desktop_action_preview(agent, "ui_click_at", &click)
        .unwrap();
    assert_eq!(preview["element"]["resolved"], true, "{preview}");
    assert_eq!(preview["element"]["name"], "Increment");
    call(kernel, agent, "ui_click_at", click).await.unwrap();
    rig.tree_with("count: 1").await;

    // Give the text field keyboard focus through accessibility, then type.
    let tree = rig.tree().await;
    call(
        kernel,
        agent,
        "ui_act",
        serde_json::json!({"ref": ref_of(&tree, "text", "Note"), "action": "focus"}),
    )
    .await
    .unwrap();
    rig.tree_with("\"Note\"").await;
    let typing = serde_json::json!({"window": rig.window, "text": "typed"});
    let preview = kernel
        .desktop_action_preview(agent, "ui_type_text", &typing)
        .unwrap();
    assert_eq!(preview["element"]["name"], "Note", "{preview}");
    call(kernel, agent, "ui_type_text", typing).await.unwrap();
    rig.tree_with("value=\"typed\"").await;

    // A single key goes to the same field.
    let backspace = serde_json::json!({"window": rig.window, "keys": "BackSpace"});
    call(kernel, agent, "ui_key", backspace).await.unwrap();
    rig.tree_with("value=\"type\"").await;

    // A modifier chord can do anything the application binds to it, so it
    // needs approval; approved, select-all then typing replaces the text.
    let select_all = serde_json::json!({"window": rig.window, "keys": "Ctrl+A"});
    let denied = call(kernel, agent, "ui_key", select_all.clone())
        .await
        .unwrap_err();
    assert!(denied.contains("requires User approval"), "{denied}");
    kernel
        .approve_tool_call(agent, "ui_key", &select_all, ApprovalPolicy::User)
        .unwrap();
    let pressed = call(kernel, agent, "ui_key", select_all).await.unwrap();
    assert_eq!(pressed["keys"], "ctrl+a");
    call(
        kernel,
        agent,
        "ui_type_text",
        serde_json::json!({"window": rig.window, "text": "new"}),
    )
    .await
    .unwrap();
    rig.tree_with("value=\"new\"").await;

    // An element crop comes from the same X server.
    let tree = rig.tree().await;
    let crop = call(
        kernel,
        agent,
        "ui_screenshot",
        serde_json::json!({"ref": ref_of(&tree, "push button", "Increment")}),
    )
    .await
    .unwrap();
    assert!(crop["width"].as_u64().unwrap() > 0 && crop["height"].as_u64().unwrap() > 0);

    rig.finish().await;
}

/// The kill switch against the real helper process.
#[tokio::test(flavor = "multi_thread")]
async fn the_kill_switch_kills_the_real_helper_process() {
    let Some(mut rig) = rig("the_kill_switch_kills_the_real_helper_process").await else {
        return;
    };
    let pid = rig.launcher.helper_pid().await.expect("helper pid");
    assert!(alive(pid));
    let tree = rig.tree().await;
    let increment = serde_json::json!({
        "ref": ref_of(&tree, "push button", "Increment"), "action": "press"
    });

    rig.kernel.desktop_stop("operator pressed stop").await;
    assert!(!alive(pid), "helper process {pid} survived the kill switch");
    assert!(rig.launcher.helper_pid().await.is_none());
    assert!(rig.launcher.isolated_environment().await.is_none());
    for (tool, arguments) in [
        ("ui_apps", serde_json::json!({})),
        ("ui_act", increment.clone()),
    ] {
        let error = call(&rig.kernel, rig.agent, tool, arguments)
            .await
            .unwrap_err();
        assert!(error.contains("kill switch"), "{tool}: {error}");
    }
    // The helper is not restarted behind the operator's back.
    assert!(rig.launcher.helper_pid().await.is_none());

    // After an operator resumes, a fresh helper and a fresh session start;
    // the old application went with the old session.
    rig.kernel.desktop_resume();
    let apps = call(&rig.kernel, rig.agent, "ui_apps", serde_json::json!({}))
        .await
        .unwrap();
    assert!(apps["windows"].as_array().unwrap().is_empty(), "{apps}");
    let fresh = rig.launcher.helper_pid().await.expect("a new helper");
    assert_ne!(fresh, pid);
    let _ = rig.app.start_kill();
    rig.kernel.desktop_stop("test finished").await;
    assert!(!alive(fresh));
}

/// A helper started by hand, without the kernel's token, serves nothing.
#[tokio::test]
async fn the_real_helper_refuses_to_run_without_a_token_and_a_wrong_one() {
    let Some(helper) = helper() else {
        eprintln!("SKIPPED the_real_helper_refuses…: the helper binary is not built");
        return;
    };
    let status = tokio::process::Command::new(&helper)
        .env_remove(kernel::desktop::protocol::TOKEN_ENV)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .unwrap();
    assert_eq!(status.code(), Some(2));

    let mut child = tokio::process::Command::new(&helper)
        .env(kernel::desktop::protocol::TOKEN_ENV, "the-right-token")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let refused =
        kernel::desktop::protocol::HelperClient::connect(stdout, stdin, "a-wrong-token").await;
    assert!(refused.is_err());
    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("the helper exits after refusing")
        .unwrap();
    assert!(!status.success());
}
