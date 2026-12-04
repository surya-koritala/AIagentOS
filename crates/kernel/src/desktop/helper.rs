//! Launching the desktop helper process.
//!
//! [`HelperLauncher`] is the [`DesktopDriver`] the kernel uses in
//! production. It starts one `starlings-desktop-helper` process per kernel,
//! hands it a per-launch token through its environment, and talks to it over
//! its standard input and output with [`super::protocol`]. Stopping the
//! launcher kills the process: with the helper gone nothing can reach the
//! accessibility bus or synthesise input.
//!
//! With [`DesktopSessionMode::Isolated`] the helper is not started in the
//! user's session. The launcher starts a private X server (`Xvfb`) and a
//! private session bus (`dbus-daemon`), and the helper finds its own
//! accessibility bus on that bus. Applications the run needs are started
//! inside that session with [`HelperLauncher::isolated_environment`];
//! nothing in it can see or drive the user's windows. This is
//! process- and display-level separation, not a virtual machine: the helper
//! and the applications still run as the same operating-system user and
//! share its files and network.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

use super::protocol::{new_token, HelperClient, TOKEN_ENV};
use super::{
    AppWindow, DesktopDriver, DesktopSessionMode, RawInput, Rect, TreeLimits, UiAction, UiNode,
    UiOutline,
};

/// Programs the isolated session needs on `PATH`.
pub const ISOLATED_SESSION_PROGRAMS: &[&str] = &["Xvfb", "dbus-daemon"];

/// Variables that would lead a process to the user's own session.
const ISOLATED_ENVIRONMENT_REMOVED: &[&str] = &[
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "AT_SPI_BUS_ADDRESS",
    "XAUTHORITY",
    "XDG_SESSION_ID",
];

struct Running {
    client: Arc<HelperClient>,
    child: Child,
    display: Option<Child>,
    bus: Option<Child>,
    mode: DesktopSessionMode,
    environment: Option<Vec<(String, String)>>,
}

/// Starts, supervises and kills the helper process.
pub struct HelperLauncher {
    executable: Option<PathBuf>,
    running: tokio::sync::Mutex<Option<Running>>,
}

fn find_program(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| candidate.is_file())
}

impl HelperLauncher {
    /// A launcher for the helper at `executable`. `None` makes the launcher
    /// report that no helper is installed.
    pub fn new(executable: Option<PathBuf>) -> Self {
        Self {
            executable,
            running: tokio::sync::Mutex::new(None),
        }
    }

    /// Environment of the running isolated session (`DISPLAY` and
    /// `DBUS_SESSION_BUS_ADDRESS`), for starting applications inside it.
    /// `None` when no isolated session is running.
    pub async fn isolated_environment(&self) -> Option<Vec<(String, String)>> {
        self.running
            .lock()
            .await
            .as_ref()
            .and_then(|running| running.environment.clone())
    }

    /// Process id of the running helper.
    pub async fn helper_pid(&self) -> Option<u32> {
        self.running
            .lock()
            .await
            .as_ref()
            .and_then(|running| running.child.id())
    }

    fn executable(&self) -> Result<&Path, String> {
        let executable = self.executable.as_deref().ok_or_else(|| {
            "no desktop helper executable was found (set `[desktop] helper` or STARLINGS_DESKTOP_HELPER)"
                .to_string()
        })?;
        if !executable.is_file() {
            return Err("the configured desktop helper executable was not found".into());
        }
        Ok(executable)
    }

    async fn first_line(child: &mut Child) -> Option<String> {
        let stdout = child.stdout.take()?;
        let mut line = String::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::io::BufReader::new(stdout).read_line(&mut line),
        )
        .await;
        let line = line.trim();
        (matches!(read, Ok(Ok(_))) && !line.is_empty()).then(|| line.to_string())
    }

    async fn start_display() -> Result<(Child, String), String> {
        let mut display = Command::new("Xvfb")
            .args([
                "-displayfd",
                "1",
                "-screen",
                "0",
                "1280x800x24",
                "-nolisten",
                "tcp",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| "the isolated display (Xvfb) could not be started".to_string())?;
        match Self::first_line(&mut display).await {
            Some(number) if number.chars().all(|digit| digit.is_ascii_digit()) => {
                Ok((display, format!(":{number}")))
            }
            _ => {
                let _ = display.start_kill();
                Err("the isolated display (Xvfb) did not report a display number".into())
            }
        }
    }

    /// A private session bus. Services it activates (the accessibility bus
    /// and registry) see only the private display.
    async fn start_bus(display: &str) -> Result<(Child, String), String> {
        let mut command = Command::new("dbus-daemon");
        command.args(["--session", "--nofork", "--print-address=1"]);
        for variable in ISOLATED_ENVIRONMENT_REMOVED {
            command.env_remove(variable);
        }
        // Its own process group: the kill switch takes the bus and
        // everything the bus started with it.
        #[cfg(unix)]
        command.process_group(0);
        let mut bus = command
            .env("DISPLAY", display)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| {
                "the isolated session bus (dbus-daemon) could not be started".to_string()
            })?;
        match Self::first_line(&mut bus).await {
            Some(address) => Ok((bus, address)),
            None => {
                let _ = bus.start_kill();
                Err("the isolated session bus did not report its address".into())
            }
        }
    }

    async fn launch(&self, mode: DesktopSessionMode) -> Result<Running, String> {
        let executable = self.executable()?;
        let token = new_token();
        let (mut command, display, bus, environment) = match mode {
            DesktopSessionMode::Current => (Command::new(executable), None, None, None),
            DesktopSessionMode::Isolated => {
                let (mut display, name) = Self::start_display().await?;
                let (bus, address) = match Self::start_bus(&name).await {
                    Ok(started) => started,
                    Err(error) => {
                        let _ = display.start_kill();
                        return Err(error);
                    }
                };
                let mut command = Command::new(executable);
                // The helper must not find the user's session: only the
                // private display and the private bus.
                for variable in ISOLATED_ENVIRONMENT_REMOVED {
                    command.env_remove(variable);
                }
                let environment = vec![
                    ("DISPLAY".to_string(), name),
                    ("DBUS_SESSION_BUS_ADDRESS".to_string(), address),
                ];
                command.envs(environment.iter().cloned());
                command.env("STARLINGS_DESKTOP_SESSION", "isolated");
                (command, Some(display), Some(bus), Some(environment))
            }
        };
        // The helper and everything it starts form one process group, so
        // the kill switch reaches all of it at once.
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command
            .env(TOKEN_ENV, &token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| "the desktop helper could not be started".to_string())?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.start_kill();
            return Err("the desktop helper has no standard streams".into());
        };
        let client = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            HelperClient::connect(stdout, stdin, &token),
        )
        .await
        .unwrap_or_else(|_| Err("the desktop helper did not answer the handshake".into()));
        match client {
            Ok(client) => Ok(Running {
                client: Arc::new(client),
                child,
                display,
                bus,
                mode,
                environment,
            }),
            Err(error) => {
                let _ = child.start_kill();
                Err(error)
            }
        }
    }

    async fn kill(running: Running) {
        let Running {
            client,
            mut child,
            display,
            bus,
            ..
        } = running;
        client.close();
        // SIGKILL: the helper gets no chance to finish what it was doing.
        #[cfg(unix)]
        for process in [Some(&child), bus.as_ref()].into_iter().flatten() {
            if let Some(group) = process.id().and_then(|pid| libc::pid_t::try_from(pid).ok()) {
                // SAFETY: `killpg` has no memory-safety preconditions; the
                // group id is the process's own, created by
                // `process_group(0)` at spawn and still reserved because
                // the child has not been reaped.
                unsafe {
                    libc::killpg(group, libc::SIGKILL);
                }
            }
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), child.wait()).await;
        for mut process in [bus, display].into_iter().flatten() {
            let _ = process.start_kill();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), process.wait()).await;
        }
    }

    async fn client(&self) -> Result<Arc<HelperClient>, String> {
        self.running
            .lock()
            .await
            .as_ref()
            .filter(|running| !running.client.is_closed())
            .map(|running| Arc::clone(&running.client))
            .ok_or_else(|| "the desktop helper is not running".to_string())
    }
}

#[async_trait::async_trait]
impl DesktopDriver for HelperLauncher {
    fn availability(&self, session: DesktopSessionMode) -> Result<(), String> {
        self.executable()?;
        if session == DesktopSessionMode::Isolated {
            for program in ISOLATED_SESSION_PROGRAMS {
                if find_program(program).is_none() {
                    return Err(format!(
                        "an isolated desktop session needs `{program}` on PATH"
                    ));
                }
            }
        }
        Ok(())
    }

    async fn start(&self, session: DesktopSessionMode) -> Result<(), String> {
        let mut running = self.running.lock().await;
        let reusable = match running.as_mut() {
            Some(current) => {
                current.mode == session
                    && !current.client.is_closed()
                    && matches!(current.child.try_wait(), Ok(None))
            }
            None => false,
        };
        if reusable {
            return Ok(());
        }
        if let Some(stale) = running.take() {
            Self::kill(stale).await;
        }
        *running = Some(self.launch(session).await?);
        Ok(())
    }

    async fn apps(&self) -> Result<Vec<AppWindow>, String> {
        self.client().await?.apps().await
    }

    async fn tree(&self, window: &str, limits: TreeLimits) -> Result<UiOutline, String> {
        self.client().await?.tree(window, limits).await
    }

    async fn node(&self, window: &str, node: u64) -> Result<UiNode, String> {
        self.client().await?.node(window, node).await
    }

    async fn act(&self, window: &str, node: u64, action: &UiAction) -> Result<(), String> {
        self.client().await?.act(window, node, action).await
    }

    async fn read(&self, window: &str, node: u64, max_chars: usize) -> Result<String, String> {
        self.client().await?.read(window, node, max_chars).await
    }

    async fn screenshot(&self, window: &str, region: Option<Rect>) -> Result<Vec<u8>, String> {
        self.client().await?.screenshot(window, region).await
    }

    async fn focus_window(&self, window: &str) -> Result<(), String> {
        self.client().await?.focus_window(window).await
    }

    async fn raw_input(&self, window: &str, input: &RawInput) -> Result<(), String> {
        self.client().await?.raw_input(window, input).await
    }

    async fn stop(&self) {
        if let Some(running) = self.running.lock().await.take() {
            Self::kill(running).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_missing_helper_is_reported_not_started() {
        let launcher = HelperLauncher::new(None);
        assert!(launcher
            .availability(DesktopSessionMode::Current)
            .unwrap_err()
            .contains("no desktop helper executable"));
        let launcher = HelperLauncher::new(Some("/nonexistent/starlings-desktop-helper".into()));
        assert!(launcher
            .availability(DesktopSessionMode::Current)
            .unwrap_err()
            .contains("was not found"));
        assert!(launcher.start(DesktopSessionMode::Current).await.is_err());
        assert!(launcher.apps().await.unwrap_err().contains("not running"));
    }
}
