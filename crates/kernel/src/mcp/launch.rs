//! Opening a channel to a configured MCP server: a stdio server is started
//! only inside the native process sandbox; an HTTP server is reached only
//! through its egress allow-list. There is no unconfined fallback.

use std::time::Duration;

use super::channel::HttpChannel;
#[cfg(target_os = "linux")]
use super::channel::StreamChannel;
use super::{McpServerConfig, McpTransport};
use crate::netfilter::{EgressPolicy, EgressResolver, SystemResolver};
use crate::process_sandbox::ProcessSandboxSettings;

/// Sandbox paths that a server's own environment allow-list cannot replace.
const RESERVED_VARIABLES: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Whether `name` may be copied into a server's environment.
pub(super) fn allowed_variable(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
        && !name.starts_with("LD_")
        && !RESERVED_VARIABLES.contains(&name)
}

fn egress_policy(server: &McpServerConfig, settings: &ProcessSandboxSettings) -> EgressPolicy {
    EgressPolicy::new(
        server.allowed_hosts.iter().cloned(),
        settings.denied_network_hosts.iter().cloned(),
        server.allowed_ports.iter().copied(),
    )
}

/// Start a stdio server in its own bubblewrap sandbox.
#[cfg(target_os = "linux")]
pub(super) fn launch_stdio(
    server: &McpServerConfig,
    settings: &ProcessSandboxSettings,
    state_dir: &std::path::Path,
) -> Result<StreamChannel, String> {
    use crate::process_sandbox as native;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    let bwrap = native::availability(settings)?;
    let command = server
        .command
        .as_deref()
        .ok_or("a stdio MCP server needs a command")?;
    let mut readonly_paths: Vec<PathBuf> = settings.readonly_paths.clone();
    readonly_paths.extend(server.readonly_paths.iter().cloned());
    if Path::new(command).is_absolute() {
        // Only the executable itself becomes visible, read-only.
        let canonical = std::fs::canonicalize(command)
            .map_err(|error| format!("MCP server command {command} is not usable: {error}"))?;
        if !canonical.is_file() {
            return Err(format!("MCP server command {command} is not a file"));
        }
        readonly_paths.push(PathBuf::from(command));
    }
    for path in &readonly_paths {
        if !path.is_absolute() || !path.exists() {
            return Err(format!(
                "MCP read-only path {} must be an existing absolute path",
                path.display()
            ));
        }
    }
    let environment: Vec<(String, String)> = server
        .env
        .iter()
        .filter(|name| allowed_variable(name))
        .filter_map(|name| std::env::var(name).ok().map(|value| (name.clone(), value)))
        .collect();

    let policy = egress_policy(server, settings);
    let mut proxy_guard: Option<(
        crate::netfilter::EgressProxy,
        crate::sandbox::PrivateDirectory,
    )> = None;
    let forwarder = native::forwarder_path(settings);
    if !policy.is_empty() {
        if forwarder.is_none() {
            return Err("MCP server network needs starlings-sandbox-forwarder, which was not found; the server is not started".into());
        }
        let directory = crate::sandbox::PrivateDirectory::create()
            .map_err(|error| format!("egress proxy directory could not be created: {error}"))?;
        let name = server.name.clone();
        let proxy = crate::netfilter::EgressProxy::bind_unix(
            &directory.path().join("proxy.sock"),
            crate::netfilter::EgressProxyContext {
                policy: Arc::new(policy),
                resolver: Arc::new(SystemResolver),
                audit: Arc::new(move |decision| {
                    tracing::info!(
                        server = %name,
                        allowed = decision.denial.is_none(),
                        port = decision.port,
                        "MCP server egress decision"
                    );
                }),
            },
        )
        .map_err(|error| format!("egress proxy could not be started: {error}"))?;
        proxy_guard = Some((proxy, directory));
    }
    let network = match (&proxy_guard, &forwarder) {
        (Some((_, directory)), Some(forwarder)) => Some(native::NetworkBinding {
            socket_dir: directory.path(),
            forwarder,
        }),
        _ => None,
    };
    let memory = server.memory_mb.unwrap_or(super::DEFAULT_MEMORY_MB) * 1024 * 1024;
    let mut child = native::spawn_service(
        native::LaunchSpec {
            bwrap: &bwrap,
            workspace: state_dir,
            program: command,
            arguments: &server.args,
            limits: native::ProcessLimits::for_sandbox(Some(memory), None),
            readonly_paths: &readonly_paths,
            writable_paths: &[],
            network,
        },
        &environment,
    )?;
    let stdin = child.stdin.take().ok_or("MCP server stdin unavailable")?;
    let stdout = child.stdout.take().ok_or("MCP server stdout unavailable")?;
    if let Some(stderr) = child.stderr.take() {
        let name = server.name.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut lines = tokio::io::BufReader::new(stderr).lines();
            let mut logged = 0_usize;
            while let Ok(Some(line)) = lines.next_line().await {
                if logged < 200 {
                    let line: String = line.chars().take(500).collect();
                    tracing::debug!(server = %name, "MCP server stderr: {line}");
                    logged += 1;
                }
            }
        });
    }
    Ok(StreamChannel::new(
        stdout,
        stdin,
        Some(Box::new((child, proxy_guard))),
    ))
}

/// Without the Linux process sandbox a stdio server cannot be isolated, so
/// it is never started.
#[cfg(not(target_os = "linux"))]
pub(super) fn launch_stdio(
    server: &McpServerConfig,
    _settings: &ProcessSandboxSettings,
    _state_dir: &std::path::Path,
) -> Result<super::channel::StreamChannel, String> {
    Err(format!(
        "MCP server '{}' was not started: stdio MCP servers run only inside the Linux process sandbox (bubblewrap), which this platform does not have. MCP servers are never launched as plain host processes",
        server.name
    ))
}

/// Connect to a Streamable HTTP server through its egress allow-list. The
/// bearer token, if any, is read from the named environment variable now
/// and kept only in memory.
pub(super) async fn connect_http(
    server: &McpServerConfig,
    settings: &ProcessSandboxSettings,
) -> Result<HttpChannel, String> {
    debug_assert_eq!(server.transport, McpTransport::Http);
    let url = server
        .url
        .as_deref()
        .ok_or("an HTTP MCP server needs a url")?;
    let url = reqwest::Url::parse(url).map_err(|_| "MCP server url is not a valid URL")?;
    let host = url
        .host_str()
        .ok_or("MCP server url has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = url
        .port_or_known_default()
        .ok_or("MCP server url has no port")?;
    let loopback_literal = host
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => {}
        "http" if loopback_literal => {}
        _ => {
            return Err(
                "MCP server url must use https (plain http only for a loopback address)".into(),
            )
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("MCP server url must not carry credentials; use bearer_token_env".into());
    }
    let policy = egress_policy(server, settings);
    let host = policy
        .check_target(&host, port)
        .map_err(|denial| format!("MCP server url refused by its egress policy: {denial}"))?;
    let addresses = SystemResolver
        .resolve(&host, port)
        .await
        .map_err(|_| "MCP server host did not resolve".to_string())?;
    let addresses = policy
        .check_resolved(&host, &addresses)
        .map_err(|denial| format!("MCP server url refused by its egress policy: {denial}"))?;
    let token = match &server.bearer_token_env {
        Some(variable) => Some(zeroize::Zeroizing::new(std::env::var(variable).map_err(
            |_| format!("MCP server credential variable {variable} is not set"),
        )?)),
        None => None,
    };
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10));
    if host.parse::<std::net::IpAddr>().is_err() {
        // Pin the admitted answer set: a later DNS change cannot move the
        // connection to another address.
        builder = builder.resolve_to_addrs(&host, &addresses);
    }
    let client = builder
        .build()
        .map_err(|_| "MCP HTTP client unavailable".to_string())?;
    Ok(HttpChannel::new(client, url, token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_allow_list_cannot_replace_sandbox_variables() {
        for name in ["LOG_LEVEL", "API_TOKEN", "_X"] {
            assert!(allowed_variable(name), "{name}");
        }
        for name in [
            "PATH",
            "HOME",
            "HTTPS_PROXY",
            "no_proxy",
            "LD_PRELOAD",
            "1X",
            "A-B",
            "",
        ] {
            assert!(!allowed_variable(name), "{name}");
        }
    }
}
