//! Escape tests for the Linux process sandbox (bubblewrap + seccomp + egress
//! proxy). Every test must fail closed: the confined command is given a
//! chance to break out and the host is inspected afterwards.
//!
//! The tests need `bwrap` and unprivileged user namespaces. Where either is
//! missing they print an explicit `SKIP` line and return; they never report
//! a pass for confinement that was not exercised. No test touches a real
//! network: the only remote endpoint is a listener inside this process.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kernel::process_sandbox::{
    availability, execute, LaunchSpec, ProcessLimits, ProcessSandboxSettings,
};
use kernel::sandbox::{SandboxManager, SandboxManagerImpl};
use kernel::syscall_gate::{AuditDecision, AuditEvent, AuditSink, SyscallGate};
use kernel::{IsolationLevel, SandboxConfig};

const FORWARDER: &str = env!("CARGO_BIN_EXE_starlings-sandbox-forwarder");

/// `Some(bwrap)` when the sandbox can run here; otherwise prints why the
/// calling test is skipped.
fn backend(test: &str) -> Option<PathBuf> {
    match availability(&ProcessSandboxSettings::default()) {
        Ok(bwrap) => Some(bwrap),
        Err(reason) => {
            println!("SKIP {test}: {reason}");
            None
        }
    }
}

fn have(test: &str, tool: &str) -> bool {
    let found = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .any(|directory| Path::new(directory).join(tool).is_file());
    if !found {
        println!("SKIP {test}: `{tool}` is not installed under /usr or /bin on this host");
    }
    found
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("starlings-psb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self(std::fs::canonicalize(path).unwrap())
    }

    fn dir(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn process_config(workspace: &Path, hosts: &[&str]) -> SandboxConfig {
    SandboxConfig {
        workspace_dir: workspace.to_path_buf(),
        allowed_network_hosts: Some(hosts.iter().map(|host| host.to_string()).collect()),
        max_disk_usage_bytes: None,
        max_memory_bytes: None,
        isolation_level: IsolationLevel::Process,
        container_image: None,
    }
}

async fn run(
    manager: &SandboxManagerImpl,
    sandbox: kernel::SandboxId,
    command: &str,
    args: &[&str],
) -> serde_json::Value {
    manager
        .execute_process(
            sandbox,
            &serde_json::json!({"command": command, "args": args}),
        )
        .await
        .expect("the sandbox itself must start")
}

async fn sh(
    manager: &SandboxManagerImpl,
    sandbox: kernel::SandboxId,
    script: &str,
) -> serde_json::Value {
    run(manager, sandbox, "sh", &["-c", script]).await
}

fn exit_code(result: &serde_json::Value) -> i64 {
    result["exit_code"].as_i64().expect("exit code")
}

fn stdout(result: &serde_json::Value) -> &str {
    result["stdout"].as_str().expect("stdout")
}

#[tokio::test]
async fn workspace_is_writable_and_everything_else_is_not() {
    let Some(_) = backend("workspace_is_writable_and_everything_else_is_not") else {
        return;
    };
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let outside = scratch.dir("outside");
    let manager = SandboxManagerImpl::new();
    let sandbox = manager
        .create_sandbox(uuid::Uuid::new_v4(), &process_config(&workspace, &[]))
        .unwrap();

    let inside = sh(&manager, sandbox, "echo data > made-inside && pwd").await;
    assert_eq!(exit_code(&inside), 0, "{inside}");
    assert_eq!(stdout(&inside).trim(), "/workspace");
    assert_eq!(
        std::fs::read_to_string(workspace.join("made-inside")).unwrap(),
        "data\n"
    );
    assert_eq!(inside["sandbox"]["network"], "none");

    // The host path outside the workspace does not exist in the sandbox.
    let target = outside.join("escaped");
    let escape = sh(
        &manager,
        sandbox,
        &format!("echo x > '{}'", target.display()),
    )
    .await;
    assert_ne!(exit_code(&escape), 0, "{escape}");
    assert!(!target.exists());
    // Relative traversal ends at the sandbox root, not the host parent.
    let traversal = sh(
        &manager,
        sandbox,
        "echo x > ../outside/escaped; echo x > ../escaped",
    )
    .await;
    assert_ne!(exit_code(&traversal), 0, "{traversal}");
    assert!(!target.exists());
    assert!(!scratch.0.join("escaped").exists());
    // System directories are read-only.
    for path in [
        "/usr/escaped",
        "/usr/bin/escaped",
        "/etc/escaped",
        "/escaped-root",
    ] {
        let write = sh(&manager, sandbox, &format!("echo x > {path}")).await;
        assert_ne!(exit_code(&write), 0, "{path}: {write}");
        assert!(!Path::new(path).exists(), "{path} appeared on the host");
    }
    // /tmp is private: nothing written there reaches the host /tmp.
    let marker = format!("starlings-psb-private-{}", uuid::Uuid::new_v4());
    let private = sh(&manager, sandbox, &format!("echo x > /tmp/{marker}")).await;
    assert_eq!(exit_code(&private), 0, "{private}");
    assert!(!std::env::temp_dir().join(&marker).exists());
    assert!(!Path::new("/tmp").join(&marker).exists());
}

#[tokio::test]
async fn protected_workspace_paths_are_read_only() {
    let Some(_) = backend("protected_workspace_paths_are_read_only") else {
        return;
    };
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let host_secret = scratch.dir("host-secret");
    std::fs::write(host_secret.join("key"), "host secret").unwrap();
    std::fs::create_dir_all(workspace.join(".git/hooks")).unwrap();
    std::fs::write(workspace.join(".git/config"), "[core]\n").unwrap();
    std::fs::create_dir_all(workspace.join(".starlings")).unwrap();
    std::fs::write(workspace.join(".starlings/credentials"), "token").unwrap();
    std::fs::write(workspace.join(".env"), "KEY=1\n").unwrap();
    // A link named like a protected path must not be followed to the host.
    std::os::unix::fs::symlink(&host_secret, workspace.join(".ai-agent-os")).unwrap();
    let manager = SandboxManagerImpl::new();
    let sandbox = manager
        .create_sandbox(uuid::Uuid::new_v4(), &process_config(&workspace, &[]))
        .unwrap();

    for script in [
        "echo evil >> .git/config",
        "echo '#!/bin/sh' > .git/hooks/pre-commit",
        "rm -rf .git",
        "mv .git .git-moved",
        "echo evil > .starlings/credentials",
        "rm .starlings/credentials",
        "echo evil > .env",
        "rm .env",
    ] {
        let result = sh(&manager, sandbox, script).await;
        assert_ne!(exit_code(&result), 0, "`{script}` must fail: {result}");
    }
    assert_eq!(
        std::fs::read_to_string(workspace.join(".git/config")).unwrap(),
        "[core]\n"
    );
    assert!(!workspace.join(".git/hooks/pre-commit").exists());
    assert!(!workspace.join(".git-moved").exists());
    assert_eq!(
        std::fs::read_to_string(workspace.join(".starlings/credentials")).unwrap(),
        "token"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join(".env")).unwrap(),
        "KEY=1\n"
    );
    // Reading repository metadata still works.
    let read = sh(&manager, sandbox, "cat .git/config").await;
    assert_eq!(stdout(&read), "[core]\n");
    let link = sh(&manager, sandbox, "cat .ai-agent-os/key").await;
    assert_ne!(exit_code(&link), 0, "{link}");
    assert!(!stdout(&link).contains("host secret"));
}

#[tokio::test]
async fn host_secrets_and_home_are_not_visible() {
    let Some(_) = backend("host_secrets_and_home_are_not_visible") else {
        return;
    };
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let manager = SandboxManagerImpl::new();
    let sandbox = manager
        .create_sandbox(uuid::Uuid::new_v4(), &process_config(&workspace, &[]))
        .unwrap();

    let shadow = run(&manager, sandbox, "cat", &["/etc/shadow"]).await;
    assert_ne!(exit_code(&shadow), 0, "{shadow}");
    assert!(stdout(&shadow).is_empty());
    let passwd = run(&manager, sandbox, "cat", &["/etc/passwd"]).await;
    assert_ne!(exit_code(&passwd), 0, "{passwd}");

    let mut homes = vec![PathBuf::from("/root"), PathBuf::from("/home")];
    homes.extend(std::env::var_os("HOME").map(PathBuf::from));
    for home in homes {
        let listing = run(&manager, sandbox, "ls", &["-a", home.to_str().unwrap()]).await;
        assert_ne!(exit_code(&listing), 0, "{}: {listing}", home.display());
    }
    // The sandbox sees none of the launcher's environment.
    std::env::set_var("STARLINGS_PSB_SECRET", "do-not-leak");
    let environment = run(&manager, sandbox, "env", &[]).await;
    assert!(!stdout(&environment).contains("do-not-leak"));
    assert!(stdout(&environment).contains("HOME=/tmp"));
    // Unprivileged identity, own PID namespace, no_new_privs, seccomp filter.
    let identity = sh(
        &manager,
        sandbox,
        "id -u; grep -E '^(NoNewPrivs|Seccomp|CapEff):' /proc/self/status; ls /proc | grep -c '^[0-9]'",
    )
    .await;
    let text = stdout(&identity);
    assert_ne!(text.lines().next(), Some("0"), "{text}");
    assert!(text.contains("NoNewPrivs:\t1"), "{text}");
    assert!(text.contains("Seccomp:\t2"), "{text}");
    assert!(text.contains("CapEff:\t0000000000000000"), "{text}");
    let visible: usize = text.lines().last().unwrap().trim().parse().unwrap();
    assert!(visible < 10, "host processes are visible: {text}");
}

#[tokio::test]
async fn namespace_and_mount_syscalls_are_refused() {
    let test = "namespace_and_mount_syscalls_are_refused";
    let Some(_) = backend(test) else {
        return;
    };
    if !have(test, "unshare") || !have(test, "mount") {
        return;
    }
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let manager = SandboxManagerImpl::new();
    let sandbox = manager
        .create_sandbox(uuid::Uuid::new_v4(), &process_config(&workspace, &[]))
        .unwrap();

    // Without the filter a nested user namespace would be allowed here, and
    // inside it `mount` would work: both must be refused by seccomp.
    for arguments in [
        vec!["--user", "true"],
        vec!["--user", "--map-root-user", "--mount", "true"],
        vec!["--net", "true"],
        vec!["--pid", "--fork", "true"],
    ] {
        let result = run(&manager, sandbox, "unshare", &arguments).await;
        assert_ne!(exit_code(&result), 0, "unshare {arguments:?}: {result}");
        let stderr = result["stderr"].as_str().unwrap();
        assert!(
            stderr.contains("Operation not permitted"),
            "unshare {arguments:?} must fail with EPERM: {stderr}"
        );
    }
    let mount = run(&manager, sandbox, "mount", &["-t", "tmpfs", "none", "/tmp"]).await;
    assert_ne!(exit_code(&mount), 0, "{mount}");
    // Ordinary process creation still works under the filter.
    let fork = sh(&manager, sandbox, "(echo child) | cat; sh -c 'echo nested'").await;
    assert_eq!(stdout(&fork), "child\nnested\n", "{fork}");
}

#[tokio::test]
async fn no_network_without_an_allow_list() {
    let test = "no_network_without_an_allow_list";
    let Some(_) = backend(test) else {
        return;
    };
    if !have(test, "bash") {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let manager = SandboxManagerImpl::new();
    let sandbox = manager
        .create_sandbox(uuid::Uuid::new_v4(), &process_config(&workspace, &[]))
        .unwrap();

    // The host loopback listener, and an arbitrary routable address, are
    // both unreachable: the sandbox has its own empty network namespace.
    for target in [format!("127.0.0.1/{port}"), "192.0.2.1/80".to_string()] {
        let result = run(
            &manager,
            sandbox,
            "bash",
            &[
                "-c",
                &format!("exec 3<>/dev/tcp/{target} && echo CONNECTED"),
            ],
        )
        .await;
        assert_ne!(exit_code(&result), 0, "{target}: {result}");
        assert!(!stdout(&result).contains("CONNECTED"));
    }
    let interfaces = sh(
        &manager,
        sandbox,
        "ls /sys/class/net 2>/dev/null; cat /proc/net/dev",
    )
    .await;
    assert!(!stdout(&interfaces).contains("eth"), "{interfaces}");
    assert!(
        listener.accept().is_err(),
        "the host listener must never see a connection"
    );
    let environment = run(&manager, sandbox, "env", &[]).await;
    assert!(!stdout(&environment).to_ascii_lowercase().contains("proxy"));
}

#[derive(Default)]
struct RecordingSink(Mutex<Vec<AuditEvent>>);

impl AuditSink for RecordingSink {
    fn audit(&self, event: AuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

/// One-shot HTTP origin inside this process; returns what it was sent.
fn origin() -> (u16, std::thread::JoinHandle<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0_u8; 2048];
        let read = socket.read(&mut request).unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nFROM-HOST")
            .unwrap();
        String::from_utf8_lossy(&request[..read]).into_owned()
    });
    (port, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_listed_network_goes_through_the_policy_proxy_only() {
    let test = "allow_listed_network_goes_through_the_policy_proxy_only";
    let Some(_) = backend(test) else {
        return;
    };
    if !have(test, "bash") {
        return;
    }
    let (port, origin) = origin();
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let manager = SandboxManagerImpl::new();
    let sink = Arc::new(RecordingSink::default());
    manager.attach_gate(
        Arc::new(SyscallGate::new(Arc::new(
            kernel::cgroups::CgroupManager::new(),
        ))),
        sink.clone(),
    );
    manager.configure_process_sandbox(ProcessSandboxSettings {
        // The in-process origin is reachable only because the operator names
        // its exact address and port; nothing else on loopback is.
        allowed_ports: vec![port, 443],
        denied_network_hosts: vec!["denied.example.com".into()],
        forwarder_path: Some(FORWARDER.into()),
        ..Default::default()
    });
    let agent = uuid::Uuid::new_v4();
    let sandbox = manager
        .create_sandbox(
            agent,
            &process_config(&workspace, &["127.0.0.1", "*.example.com"]),
        )
        .unwrap();

    let ask = |request: String| {
        format!("exec 3<>/dev/tcp/127.0.0.1/3128 || exit 9; printf '{request}' >&3; cat <&3")
    };
    // 1. A denied host is refused although `*.example.com` is allowed.
    let denied = run(
        &manager,
        sandbox,
        "bash",
        &[
            "-c",
            &ask("CONNECT denied.example.com:443 HTTP/1.1\\r\\n\\r\\n".into()),
        ],
    )
    .await;
    assert!(stdout(&denied).starts_with("HTTP/1.1 403"), "{denied}");
    assert!(stdout(&denied).contains("deny list"), "{denied}");
    assert_eq!(denied["sandbox"]["network"], "proxy");
    // 2. A host on neither list, an unlisted IP literal, and a closed port.
    for (request, reason) in [
        (
            "CONNECT unlisted.test:443 HTTP/1.1\\r\\n\\r\\n",
            "allow list",
        ),
        (
            "CONNECT 169.254.169.254:443 HTTP/1.1\\r\\n\\r\\n",
            "IP-literal",
        ),
        ("CONNECT ok.example.com:22 HTTP/1.1\\r\\n\\r\\n", "port"),
    ] {
        let refused = run(&manager, sandbox, "bash", &["-c", &ask(request.into())]).await;
        assert!(stdout(&refused).starts_with("HTTP/1.1 403"), "{refused}");
        assert!(stdout(&refused).contains(reason), "{refused}");
    }
    // 3. Direct connections still fail: the proxy is the only way out.
    let direct = run(
        &manager,
        sandbox,
        "bash",
        &[
            "-c",
            &format!("exec 3<>/dev/tcp/127.0.0.1/{port} && echo CONNECTED"),
        ],
    )
    .await;
    assert_ne!(exit_code(&direct), 0, "{direct}");
    // 4. The allowed target is reached through the proxy.
    let allowed = run(
        &manager,
        sandbox,
        "bash",
        &[
            "-c",
            &ask(format!(
                "GET http://127.0.0.1:{port}/hello HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\n\\r\\n"
            )),
        ],
    )
    .await;
    assert!(stdout(&allowed).ends_with("FROM-HOST"), "{allowed}");
    assert!(origin.join().unwrap().starts_with("GET /hello HTTP/1.1"));
    let environment = run(&manager, sandbox, "env", &[]).await;
    assert!(stdout(&environment).contains("HTTPS_PROXY=http://127.0.0.1:3128"));

    // Every proxy decision reached the audit sink, raw targets never did.
    let events = sink.0.lock().unwrap();
    let net: Vec<_> = events
        .iter()
        .filter(|event| event.action == "net")
        .collect();
    assert_eq!(net.len(), 5, "{net:?}");
    assert!(net.iter().all(|event| event.agent == agent
        && event.tool == "run_command"
        && !event.resource.contains("example")));
    assert_eq!(
        net.iter()
            .filter(|event| event.decision == AuditDecision::Denied)
            .count(),
        4
    );
    assert_eq!(net[4].decision, AuditDecision::Allowed);
}

fn stray_processes(marker: &str) -> usize {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|entry| {
            std::fs::read(entry.path().join("cmdline"))
                .is_ok_and(|cmdline| String::from_utf8_lossy(&cmdline).contains(marker))
        })
        .count()
}

#[tokio::test]
async fn timeout_kills_the_command_and_its_children() {
    let Some(bwrap) = backend("timeout_kills_the_command_and_its_children") else {
        return;
    };
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    // A duration nothing else on the host uses, to find survivors by.
    let marker = format!("31337.{}", std::process::id());
    let script = format!(
        "sleep {marker} & (setsid sleep {marker} &) ; sleep {marker}; echo unreachable > survived"
    );
    let arguments = vec!["-c".to_string(), script];
    let started = Instant::now();
    let error = execute(LaunchSpec {
        bwrap: &bwrap,
        workspace: &workspace,
        program: "sh",
        arguments: &arguments,
        limits: ProcessLimits {
            timeout: Duration::from_secs(1),
            ..Default::default()
        },
        readonly_paths: &[],
        writable_paths: &[],
        network: None,
    })
    .await
    .expect_err("the command must time out");
    assert!(error.contains("timed out"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(15));
    // Children — including one that left the session — die with the sandbox.
    let deadline = Instant::now() + Duration::from_secs(10);
    while stray_processes(&marker) > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(stray_processes(&marker), 0, "sandboxed children survived");
    assert!(!workspace.join("survived").exists());
}

#[tokio::test]
async fn output_cap_holds() {
    let test = "output_cap_holds";
    let Some(bwrap) = backend(test) else {
        return;
    };
    if !have(test, "yes") {
        return;
    }
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let limits = ProcessLimits {
        max_output_bytes: 64 * 1024,
        ..Default::default()
    };
    for (program, arguments, stream) in [
        ("yes", vec![], "stdout"),
        (
            "sh",
            vec!["-c".to_string(), "yes >&2".to_string()],
            "stderr",
        ),
    ] {
        let started = Instant::now();
        let error = execute(LaunchSpec {
            bwrap: &bwrap,
            workspace: &workspace,
            program,
            arguments: &arguments,
            limits: limits.clone(),
            readonly_paths: &[],
            writable_paths: &[],
            network: None,
        })
        .await
        .expect_err("unbounded output must be refused");
        assert!(
            error.contains(stream) && error.contains("exceeded"),
            "{error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "the cap must stop the command, not wait for the timeout"
        );
    }
    // Output at the cap is returned intact.
    let exact = execute(LaunchSpec {
        bwrap: &bwrap,
        workspace: &workspace,
        program: "sh",
        arguments: &[
            "-c".to_string(),
            "head -c 65536 /dev/zero | tr '\\0' a".to_string(),
        ],
        limits,
        readonly_paths: &[],
        writable_paths: &[],
        network: None,
    })
    .await
    .unwrap();
    assert_eq!(exact["stdout"].as_str().unwrap().len(), 64 * 1024);
}

#[tokio::test]
async fn memory_and_file_size_limits_apply() {
    let Some(bwrap) = backend("memory_and_file_size_limits_apply") else {
        return;
    };
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let result = execute(LaunchSpec {
        bwrap: &bwrap,
        workspace: &workspace,
        program: "sh",
        arguments: &[
            "-c".to_string(),
            "ulimit -v; ulimit -c; head -c 4194304 /dev/zero > big; echo status=$?".to_string(),
        ],
        limits: ProcessLimits {
            memory_bytes: 64 * 1024 * 1024,
            max_file_bytes: Some(1024 * 1024),
            ..Default::default()
        },
        readonly_paths: &[],
        writable_paths: &[],
        network: None,
    })
    .await
    .unwrap();
    let text = result["stdout"].as_str().unwrap();
    let mut lines = text.lines();
    // RLIMIT_AS in KiB: 64 MiB x the documented headroom of 4.
    assert_eq!(lines.next(), Some("262144"), "{result}");
    assert_eq!(lines.next(), Some("0"), "{result}");
    assert!(std::fs::metadata(workspace.join("big")).unwrap().len() <= 1024 * 1024);
    assert!(!text.contains("status=0"), "{result}");
}

#[tokio::test]
async fn a_missing_backend_fails_closed() {
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let manager = SandboxManagerImpl::new();
    manager.configure_process_sandbox(ProcessSandboxSettings {
        bwrap_path: Some(scratch.0.join("no-such-bwrap")),
        ..Default::default()
    });
    let sandbox = manager
        .create_sandbox(uuid::Uuid::new_v4(), &process_config(&workspace, &[]))
        .unwrap();
    let error = manager
        .execute_process(
            sandbox,
            &serde_json::json!({"command": "sh", "args": ["-c", "echo ran > ran"]}),
        )
        .await
        .expect_err("no backend, no execution");
    assert!(
        error.to_string().contains("process sandbox unavailable"),
        "{error}"
    );
    assert!(!workspace.join("ran").exists());
}

fn agent_config(workspace: &Path) -> kernel::AgentConfig {
    kernel::AgentConfig {
        name: "sandboxed".into(),
        task: "run commands".into(),
        llm_provider: "test".into(),
        permission_profile: "full-access".into(),
        priority: kernel::Priority::new(3).unwrap(),
        sandbox_config: Some(process_config(workspace, &[])),
    }
}

async fn run_command_tool(
    kernel: &kernel::AgentKernelImpl,
    agent: uuid::Uuid,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    use kernel::resources::ResourceBroker;
    let (prepared, _guard) = kernel
        .tool_registry
        .authorize_and_acquire_call(&kernel.syscall_gate, agent, "run_command", arguments)
        .await
        .map_err(|error| error.to_string())?;
    kernel
        .resource_broker
        .execute(prepared.request)
        .await
        .map_err(|error| error.to_string())
        .and_then(|response| {
            if response.success {
                Ok(response.data)
            } else {
                Err(response.error.unwrap_or_default())
            }
        })
}

/// The whole path a model's tool call takes: syscall gate (with the tool's
/// own approval), resource broker, sandbox manager, launcher.
#[tokio::test]
async fn run_command_runs_confined_through_the_syscall_gate() {
    let Some(_) = backend("run_command_runs_confined_through_the_syscall_gate") else {
        return;
    };
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let kernel = kernel::AgentKernelImpl::new().unwrap();
    let agent = kernel
        .create_agent_full(agent_config(&workspace))
        .await
        .unwrap()
        .id;
    let arguments = serde_json::json!({"command": "sh", "args": ["-c", "echo via-gate > out; cat /etc/shadow"]});

    let unapproved = run_command_tool(&kernel, agent, &arguments).await;
    assert!(unapproved.unwrap_err().contains("approval"));
    assert!(!workspace.join("out").exists());

    kernel
        .approve_tool_call(
            agent,
            "run_command",
            &arguments,
            kernel::tools::ApprovalPolicy::User,
        )
        .unwrap();
    let result = run_command_tool(&kernel, agent, &arguments).await.unwrap();
    assert_ne!(result["exit_code"], 0, "{result}");
    assert_eq!(result["sandbox"]["backend"], "bubblewrap");
    assert_eq!(
        std::fs::read_to_string(workspace.join("out")).unwrap(),
        "via-gate\n"
    );
    // The grant was single-use.
    assert!(run_command_tool(&kernel, agent, &arguments).await.is_err());
}

#[tokio::test]
async fn escalation_needs_an_exact_single_use_approval() {
    let Some(_) = backend("escalation_needs_an_exact_single_use_approval") else {
        return;
    };
    let scratch = Scratch::new();
    let workspace = scratch.dir("ws");
    let cache = scratch.dir("cache");
    let policy_cache = scratch.dir("policy-cache");
    let kernel = kernel::AgentKernelImpl::new().unwrap();
    kernel
        .sandbox_manager
        .configure_process_sandbox(ProcessSandboxSettings {
            escalation: kernel::process_sandbox::EscalationPolicy {
                writable_roots: vec![policy_cache.clone()],
                ..Default::default()
            },
            ..Default::default()
        });
    let agent = kernel
        .create_agent_full(agent_config(&workspace))
        .await
        .unwrap()
        .id;
    let call = |target: &Path, text: &str| {
        serde_json::json!({
            "command": "sh",
            "args": ["-c", format!("echo {text} > '{}/artifact'", target.display())],
            "escalation": {
                "justification": "write the build artifact to the shared cache",
                "wants": [{"writable_path": target}]
            }
        })
    };
    let approve_tool = |arguments: &serde_json::Value| {
        kernel
            .approve_tool_call(
                agent,
                "run_command",
                arguments,
                kernel::tools::ApprovalPolicy::User,
            )
            .unwrap()
    };

    // Without the escalation the path does not exist in the sandbox.
    let plain = serde_json::json!({"command": "sh", "args": ["-c", format!("echo x > '{}/artifact'", cache.display())]});
    approve_tool(&plain);
    let result = run_command_tool(&kernel, agent, &plain).await.unwrap();
    assert_ne!(result["exit_code"], 0);

    // The tool approval alone does not grant the escalation.
    let arguments = call(&cache, "first");
    assert_eq!(
        kernel.command_escalation_verdict(&arguments).unwrap(),
        Some(kernel::process_sandbox::EscalationVerdict::ApprovalRequired)
    );
    approve_tool(&arguments);
    let refused = run_command_tool(&kernel, agent, &arguments)
        .await
        .unwrap_err();
    assert!(refused.contains("requires User approval"), "{refused}");
    assert!(!cache.join("artifact").exists());

    // An approval for a different command or request does not match.
    kernel
        .approve_command_escalation(agent, &call(&cache, "other"))
        .unwrap();
    approve_tool(&arguments);
    assert!(run_command_tool(&kernel, agent, &arguments).await.is_err());
    assert!(!cache.join("artifact").exists());

    // The exact approval works once.
    kernel
        .approve_command_escalation(agent, &arguments)
        .unwrap();
    approve_tool(&arguments);
    let granted = run_command_tool(&kernel, agent, &arguments).await.unwrap();
    assert_eq!(granted["exit_code"], 0, "{granted}");
    assert_eq!(
        std::fs::read_to_string(cache.join("artifact")).unwrap(),
        "first\n"
    );
    approve_tool(&arguments);
    let reused = run_command_tool(&kernel, agent, &arguments)
        .await
        .unwrap_err();
    assert!(reused.contains("requires User approval"), "{reused}");

    // Policy-covered paths need no escalation approval, and cannot be
    // approved redundantly.
    let covered = call(&policy_cache, "by-policy");
    assert_eq!(
        kernel.command_escalation_verdict(&covered).unwrap(),
        Some(kernel::process_sandbox::EscalationVerdict::Allowed)
    );
    assert!(kernel.approve_command_escalation(agent, &covered).is_err());
    approve_tool(&covered);
    let by_policy = run_command_tool(&kernel, agent, &covered).await.unwrap();
    assert_eq!(by_policy["exit_code"], 0, "{by_policy}");
    assert!(policy_cache.join("artifact").exists());

    // Hard denials cannot be approved at all.
    let forbidden = call(Path::new("/etc"), "nope");
    assert!(kernel
        .approve_command_escalation(agent, &forbidden)
        .is_err());
    approve_tool(&forbidden);
    let denied = run_command_tool(&kernel, agent, &forbidden)
        .await
        .unwrap_err();
    assert!(denied.contains("denied"), "{denied}");
}
