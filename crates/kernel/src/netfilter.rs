//! Egress policy and forward proxy for sandboxed commands.
//!
//! Linux analogue: `net/netfilter` (an OUTPUT-chain policy). A command run by
//! the process sandbox has its own, empty network namespace, so it has no
//! route to anything. When the sandbox has a network allowlist, the launcher
//! exposes exactly one way out: this proxy, reached over a Unix socket bound
//! into the sandbox. Every connection is checked against an [`EgressPolicy`]
//! and every decision is reported to an [`EgressAuditFn`].
//!
//! The proxy speaks `CONNECT host:port` (tunnels, used for HTTPS) and
//! absolute-form HTTP/1.x requests (`GET http://host/path`). It never
//! interprets TLS and it connects only to the addresses it validated, so a
//! DNS answer that changes after the check cannot redirect the connection.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Ports reachable through the proxy unless the policy says otherwise.
pub const DEFAULT_EGRESS_PORTS: [u16; 2] = [80, 443];
const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROXY_CONNECTIONS: usize = 64;

/// Why the proxy refused a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDenial {
    /// The target is not a syntactically valid host and port.
    InvalidTarget,
    /// The host matches the deny list. Deny always wins over allow.
    DeniedHost,
    /// The host is not on the allow list.
    NotAllowed,
    /// The target is an IP literal that was not explicitly allowed.
    IpLiteral,
    /// The port is not permitted.
    Port,
    /// The name resolved to no address.
    Unresolvable,
    /// The name resolved to a loopback, link-local, private, or otherwise
    /// non-public address (DNS-rebinding guard).
    NonPublicAddress,
}

impl std::fmt::Display for EgressDenial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidTarget => "invalid proxy target",
            Self::DeniedHost => "host is on the sandbox deny list",
            Self::NotAllowed => "host is not on the sandbox allow list",
            Self::IpLiteral => "IP-literal targets are not allowed",
            Self::Port => "port is not allowed",
            Self::Unresolvable => "host did not resolve",
            Self::NonPublicAddress => "host resolves to a non-public address",
        })
    }
}

/// Host and port policy enforced by the proxy.
///
/// Host patterns are lower-case names. A pattern `*.example.com` matches
/// every strict subdomain of `example.com` (not `example.com` itself); any
/// other pattern matches exactly.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    allowed_hosts: BTreeSet<String>,
    denied_hosts: BTreeSet<String>,
    allowed_ports: BTreeSet<u16>,
    allowed_ip_literals: BTreeSet<IpAddr>,
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn pattern_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.')),
        None => pattern == host,
    }
}

impl EgressPolicy {
    /// Build a policy. IP literals found in `allowed_hosts` are treated as
    /// explicitly allowed literals. An empty `allowed_ports` selects
    /// [`DEFAULT_EGRESS_PORTS`].
    pub fn new(
        allowed_hosts: impl IntoIterator<Item = String>,
        denied_hosts: impl IntoIterator<Item = String>,
        allowed_ports: impl IntoIterator<Item = u16>,
    ) -> Self {
        let mut policy = Self {
            denied_hosts: denied_hosts
                .into_iter()
                .map(|host| normalize_host(&host))
                .filter(|host| !host.is_empty())
                .collect(),
            allowed_ports: allowed_ports.into_iter().collect(),
            ..Self::default()
        };
        if policy.allowed_ports.is_empty() {
            policy.allowed_ports.extend(DEFAULT_EGRESS_PORTS);
        }
        for host in allowed_hosts {
            let host = normalize_host(&host);
            if let Ok(ip) = host.parse::<IpAddr>() {
                policy.allowed_ip_literals.insert(ip);
            } else if !host.is_empty() {
                policy.allowed_hosts.insert(host);
            }
        }
        policy
    }

    /// Whether the policy allows nothing at all, in which case no proxy is
    /// started and the command has no network.
    pub fn is_empty(&self) -> bool {
        self.allowed_hosts.is_empty() && self.allowed_ip_literals.is_empty()
    }

    fn denied(&self, host: &str) -> bool {
        self.denied_hosts
            .iter()
            .any(|pattern| pattern_matches(pattern, host))
    }

    /// Check a requested host and port before any name resolution.
    ///
    /// Returns the normalized host. Order: deny list, port, then IP-literal
    /// and allow-list membership.
    pub fn check_target(&self, host: &str, port: u16) -> Result<String, EgressDenial> {
        let host = normalize_host(host);
        if host.is_empty() || host.contains(['/', '@', ' ', '\\']) {
            return Err(EgressDenial::InvalidTarget);
        }
        if self.denied(&host) {
            return Err(EgressDenial::DeniedHost);
        }
        if !self.allowed_ports.contains(&port) {
            return Err(EgressDenial::Port);
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return if self.allowed_ip_literals.contains(&ip) {
                Ok(host)
            } else {
                Err(EgressDenial::IpLiteral)
            };
        }
        // Reject forms that some resolvers read as IPv4 literals
        // (`2130706433`, `0x7f.1`, `127.1`): an all-numeric final label is
        // never a valid top-level domain.
        let numeric_tld = host.rsplit('.').next().is_some_and(|label| {
            label.starts_with("0x") || label.bytes().all(|byte| byte.is_ascii_digit())
        });
        if numeric_tld {
            return Err(EgressDenial::IpLiteral);
        }
        if self
            .allowed_hosts
            .iter()
            .any(|pattern| pattern_matches(pattern, &host))
        {
            Ok(host)
        } else {
            Err(EgressDenial::NotAllowed)
        }
    }

    /// Check the complete resolved answer for a host accepted by
    /// [`Self::check_target`]. One non-public address poisons the whole
    /// answer. Explicitly allowed IP literals are exempt: the operator named
    /// that exact address.
    pub fn check_resolved(
        &self,
        host: &str,
        addresses: &[SocketAddr],
    ) -> Result<Vec<SocketAddr>, EgressDenial> {
        if addresses.is_empty() {
            return Err(EgressDenial::Unresolvable);
        }
        if host
            .parse::<IpAddr>()
            .is_ok_and(|ip| self.allowed_ip_literals.contains(&ip))
        {
            return Ok(addresses.to_vec());
        }
        if addresses
            .iter()
            .all(|address| crate::sandbox::is_public_ip(address.ip()))
        {
            Ok(addresses.to_vec())
        } else {
            Err(EgressDenial::NonPublicAddress)
        }
    }
}

/// Name resolution used by the proxy; replaceable so tests never touch DNS.
#[async_trait::async_trait]
pub trait EgressResolver: Send + Sync {
    /// Resolve `host` to every address it maps to, with `port` applied.
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>>;
}

/// Resolver backed by the host's system resolver.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

#[async_trait::async_trait]
impl EgressResolver for SystemResolver {
    async fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }
}

/// One proxy decision, reported for every connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressDecision {
    /// Requested host as received (normalized when it parsed).
    pub host: String,
    /// Requested port (0 when the request could not be parsed).
    pub port: u16,
    /// `None` when the connection was allowed.
    pub denial: Option<EgressDenial>,
}

/// Callback receiving every proxy decision.
pub type EgressAuditFn = Arc<dyn Fn(&EgressDecision) + Send + Sync>;

/// Shared state of one proxy instance.
#[derive(Clone)]
pub struct EgressProxyContext {
    /// Policy applied to every connection.
    pub policy: Arc<EgressPolicy>,
    /// Name resolver.
    pub resolver: Arc<dyn EgressResolver>,
    /// Decision sink.
    pub audit: EgressAuditFn,
}

struct ParsedRequest {
    host: String,
    port: u16,
    /// `None` for CONNECT; otherwise the rewritten origin-form head.
    forward_head: Option<Vec<u8>>,
}

fn parse_request(head: &str) -> Option<ParsedRequest> {
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?;
    let target = request_line.next()?;
    let version = request_line.next()?;
    if request_line.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return None;
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        // authority-form; the port is mandatory.
        let url = reqwest::Url::parse(&format!("http://{target}/")).ok()?;
        if !url.username().is_empty() || url.password().is_some() || url.path() != "/" {
            return None;
        }
        let explicit_port = target.rsplit_once(':')?.1.parse::<u16>().ok()?;
        return Some(ParsedRequest {
            host: normalize_host(url.host_str()?),
            port: explicit_port,
            forward_head: None,
        });
    }
    let url = reqwest::Url::parse(target).ok()?;
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = normalize_host(url.host_str()?);
    let port = url.port_or_known_default()?;
    let mut origin = url.path().to_string();
    if let Some(query) = url.query() {
        origin.push('?');
        origin.push_str(query);
    }
    let mut forward = format!("{method} {origin} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let name = line.split(':').next().unwrap_or_default().trim();
        if ["proxy-connection", "proxy-authorization", "connection"]
            .iter()
            .any(|hop| name.eq_ignore_ascii_case(hop))
        {
            continue;
        }
        forward.push_str(line);
        forward.push_str("\r\n");
    }
    // One request per upstream connection: a later request on the same
    // client connection must come back through the policy check.
    forward.push_str("Connection: close\r\n\r\n");
    Some(ParsedRequest {
        host,
        port,
        forward_head: Some(forward.into_bytes()),
    })
}

async fn respond<S: AsyncWrite + Unpin>(stream: &mut S, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Serve one client connection: read the request head, apply the policy,
/// audit the decision, and tunnel or forward on success.
pub async fn handle_connection<S>(mut stream: S, context: EgressProxyContext)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = Vec::with_capacity(1024);
    let head_end = match tokio::time::timeout(HEADER_TIMEOUT, async {
        loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                return Some(position + 4);
            }
            if buffer.len() >= MAX_HEADER_BYTES {
                return None;
            }
            let mut chunk = [0_u8; 2048];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            }
        }
    })
    .await
    {
        Ok(Some(end)) => end,
        _ => {
            (context.audit)(&EgressDecision {
                host: String::new(),
                port: 0,
                denial: Some(EgressDenial::InvalidTarget),
            });
            respond(&mut stream, "400 Bad Request", "invalid proxy request\n").await;
            return;
        }
    };
    let parsed = std::str::from_utf8(&buffer[..head_end])
        .ok()
        .and_then(parse_request);
    let Some(request) = parsed else {
        (context.audit)(&EgressDecision {
            host: String::new(),
            port: 0,
            denial: Some(EgressDenial::InvalidTarget),
        });
        respond(&mut stream, "400 Bad Request", "invalid proxy request\n").await;
        return;
    };

    let admitted = async {
        let host = context.policy.check_target(&request.host, request.port)?;
        let addresses = context
            .resolver
            .resolve(&host, request.port)
            .await
            .map_err(|_| EgressDenial::Unresolvable)?;
        context.policy.check_resolved(&host, &addresses)
    }
    .await;
    (context.audit)(&EgressDecision {
        host: request.host.clone(),
        port: request.port,
        denial: admitted.as_ref().err().cloned(),
    });
    let addresses = match admitted {
        Ok(addresses) => addresses,
        Err(denial) => {
            respond(&mut stream, "403 Forbidden", &format!("{denial}\n")).await;
            return;
        }
    };

    // Connect only to validated addresses; never resolve a second time.
    let mut upstream = None;
    for address in addresses {
        if let Ok(Ok(connected)) =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(address)).await
        {
            upstream = Some(connected);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        respond(&mut stream, "502 Bad Gateway", "upstream unreachable\n").await;
        return;
    };
    let preface = match &request.forward_head {
        None => stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_ok(),
        Some(head) => upstream.write_all(head).await.is_ok(),
    };
    if !preface || upstream.write_all(&buffer[head_end..]).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
}

/// A running proxy bound to a Unix socket. Dropping it stops the listener,
/// aborts in-flight tunnels, and removes the socket.
#[cfg(unix)]
pub struct EgressProxy {
    socket_path: std::path::PathBuf,
    accept_task: tokio::task::JoinHandle<()>,
}

#[cfg(unix)]
impl EgressProxy {
    /// Bind the proxy at `socket_path` and start serving on the current
    /// Tokio runtime.
    pub fn bind_unix(
        socket_path: &std::path::Path,
        context: EgressProxyContext,
    ) -> std::io::Result<Self> {
        let listener = tokio::net::UnixListener::bind(socket_path)?;
        let accept_task = tokio::spawn(async move {
            let limit = Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNECTIONS));
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let Ok(permit) = Arc::clone(&limit).acquire_owned().await else {
                    return;
                };
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let context = context.clone();
                // Owned by the JoinSet: aborting the accept task aborts
                // every tunnel with it.
                connections.spawn(async move {
                    handle_connection(stream, context).await;
                    drop(permit);
                });
                while connections.try_join_next().is_some() {}
            }
        });
        Ok(Self {
            socket_path: socket_path.to_path_buf(),
            accept_task,
        })
    }

    /// Path of the listening socket.
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }
}

#[cfg(unix)]
impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.accept_task.abort();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// A running proxy bound to a loopback TCP port, for clients that cannot
/// speak to a Unix socket (a browser launched with `--proxy-server`). It
/// applies exactly the same policy path as [`EgressProxy`]. Dropping it stops
/// the listener and aborts in-flight tunnels.
pub struct LoopbackEgressProxy {
    address: SocketAddr,
    accept_task: tokio::task::JoinHandle<()>,
}

impl LoopbackEgressProxy {
    /// Bind `127.0.0.1` on an ephemeral port and start serving on the current
    /// Tokio runtime.
    pub async fn bind(context: EgressProxyContext) -> std::io::Result<Self> {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let accept_task = tokio::spawn(async move {
            let limit = Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNECTIONS));
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let Ok(permit) = Arc::clone(&limit).acquire_owned().await else {
                    return;
                };
                let Ok((stream, peer)) = listener.accept().await else {
                    return;
                };
                if !peer.ip().is_loopback() {
                    continue;
                }
                let context = context.clone();
                connections.spawn(async move {
                    handle_connection(stream, context).await;
                    drop(permit);
                });
                while connections.try_join_next().is_some() {}
            }
        });
        Ok(Self {
            address,
            accept_task,
        })
    }

    /// Address the proxy listens on.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for LoopbackEgressProxy {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn policy(allow: &[&str], deny: &[&str]) -> EgressPolicy {
        EgressPolicy::new(
            allow.iter().map(|host| host.to_string()),
            deny.iter().map(|host| host.to_string()),
            [],
        )
    }

    struct FixedResolver(Vec<SocketAddr>);

    #[async_trait::async_trait]
    impl EgressResolver for FixedResolver {
        async fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
            Ok(self.0.clone())
        }
    }

    fn context(
        policy: EgressPolicy,
        resolved: Vec<SocketAddr>,
    ) -> (EgressProxyContext, Arc<Mutex<Vec<EgressDecision>>>) {
        let decisions = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&decisions);
        (
            EgressProxyContext {
                policy: Arc::new(policy),
                resolver: Arc::new(FixedResolver(resolved)),
                audit: Arc::new(move |decision| sink.lock().unwrap().push(decision.clone())),
            },
            decisions,
        )
    }

    async fn exchange(context: EgressProxyContext, request: &str) -> String {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(handle_connection(server, context));
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut response))
            .await
            .expect("proxy answered");
        // The proxy holds a tunnel open until the client closes its side.
        drop(client);
        served.await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[test]
    fn deny_wins_over_allow() {
        let policy = policy(
            &["api.example.com", "*.example.com"],
            &["api.example.com", "*.internal.example.com"],
        );
        assert_eq!(
            policy.check_target("api.example.com", 443),
            Err(EgressDenial::DeniedHost)
        );
        assert_eq!(
            policy.check_target("API.Example.com.", 443),
            Err(EgressDenial::DeniedHost)
        );
        assert_eq!(
            policy.check_target("db.internal.example.com", 443),
            Err(EgressDenial::DeniedHost)
        );
        assert_eq!(
            policy.check_target("cdn.example.com", 443),
            Ok("cdn.example.com".into())
        );
    }

    #[test]
    fn hosts_outside_the_allow_list_and_wildcard_apex_are_refused() {
        let policy = policy(&["*.example.com", "exact.test"], &[]);
        assert_eq!(
            policy.check_target("other.test", 443),
            Err(EgressDenial::NotAllowed)
        );
        assert_eq!(
            policy.check_target("example.com", 443),
            Err(EgressDenial::NotAllowed)
        );
        assert_eq!(
            policy.check_target("evilexample.com", 443),
            Err(EgressDenial::NotAllowed)
        );
        assert_eq!(
            policy.check_target("exact.test", 80),
            Ok("exact.test".into())
        );
    }

    #[test]
    fn ip_literals_are_blocked_unless_explicitly_allowed() {
        let policy = policy(&["example.com", "203.0.113.7"], &[]);
        for literal in [
            "93.184.216.34",
            "127.0.0.1",
            "[::1]",
            "::ffff:127.0.0.1",
            "2130706433",
            "0x7f.0.0.1",
            "127.1",
        ] {
            assert_eq!(
                policy.check_target(literal, 80),
                Err(EgressDenial::IpLiteral),
                "{literal}"
            );
        }
        assert_eq!(
            policy.check_target("203.0.113.7", 443),
            Ok("203.0.113.7".into())
        );
    }

    #[test]
    fn only_ports_80_and_443_are_allowed_by_default() {
        let default_ports = policy(&["example.com"], &[]);
        for port in [22, 25, 8080, 8443, 3306, 0] {
            assert_eq!(
                default_ports.check_target("example.com", port),
                Err(EgressDenial::Port)
            );
        }
        assert!(default_ports.check_target("example.com", 80).is_ok());
        assert!(default_ports.check_target("example.com", 443).is_ok());
        let custom = EgressPolicy::new(["example.com".to_string()], [], [8443]);
        assert!(custom.check_target("example.com", 8443).is_ok());
        assert_eq!(
            custom.check_target("example.com", 443),
            Err(EgressDenial::Port)
        );
    }

    #[test]
    fn private_range_resolution_is_blocked() {
        let policy = policy(&["rebind.example.com"], &[]);
        for private in [
            "127.0.0.1:443",
            "10.1.2.3:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "169.254.169.254:443",
            "100.64.0.1:443",
            "0.0.0.0:443",
            "[::1]:443",
            "[fe80::1]:443",
            "[fd00::1]:443",
            "[::ffff:10.0.0.1]:443",
        ] {
            let address: SocketAddr = private.parse().unwrap();
            assert_eq!(
                policy.check_resolved("rebind.example.com", &[address]),
                Err(EgressDenial::NonPublicAddress),
                "{private}"
            );
            // One private record poisons an otherwise public answer.
            let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
            assert_eq!(
                policy.check_resolved("rebind.example.com", &[public, address]),
                Err(EgressDenial::NonPublicAddress)
            );
        }
        assert_eq!(
            policy.check_resolved("rebind.example.com", &[]),
            Err(EgressDenial::Unresolvable)
        );
    }

    #[tokio::test]
    async fn proxy_refuses_denied_host_before_resolution_and_audits_it() {
        let (context, decisions) = context(
            policy(&["*.example.com"], &["blocked.example.com"]),
            vec!["93.184.216.34:443".parse().unwrap()],
        );
        let response = exchange(
            context,
            "CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert_eq!(
            decisions.lock().unwrap().as_slice(),
            &[EgressDecision {
                host: "blocked.example.com".into(),
                port: 443,
                denial: Some(EgressDenial::DeniedHost),
            }]
        );
    }

    #[tokio::test]
    async fn proxy_blocks_rebinding_port_literal_and_malformed_requests() {
        let cases = [
            (
                "CONNECT rebind.example.com:443 HTTP/1.1\r\n\r\n",
                "403",
                EgressDenial::NonPublicAddress,
            ),
            (
                "CONNECT rebind.example.com:22 HTTP/1.1\r\n\r\n",
                "403",
                EgressDenial::Port,
            ),
            (
                "GET http://169.254.169.254/latest/meta-data HTTP/1.1\r\n\r\n",
                "403",
                EgressDenial::IpLiteral,
            ),
            (
                "GET http://unlisted.test/ HTTP/1.1\r\n\r\n",
                "403",
                EgressDenial::NotAllowed,
            ),
            (
                "GET /relative HTTP/1.1\r\nHost: rebind.example.com\r\n\r\n",
                "400",
                EgressDenial::InvalidTarget,
            ),
            (
                "CONNECT user@rebind.example.com:443 HTTP/1.1\r\n\r\n",
                "400",
                EgressDenial::InvalidTarget,
            ),
            (
                "CONNECT rebind.example.com HTTP/1.1\r\n\r\n",
                "400",
                EgressDenial::InvalidTarget,
            ),
        ];
        for (request, status, denial) in cases {
            let (context, decisions) = context(
                policy(&["rebind.example.com"], &[]),
                vec!["10.0.0.5:443".parse().unwrap()],
            );
            let response = exchange(context, request).await;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{request}: {response}"
            );
            let decisions = decisions.lock().unwrap();
            assert_eq!(decisions.len(), 1, "{request}");
            assert_eq!(decisions[0].denial, Some(denial), "{request}");
        }
    }

    /// The allowed path, against an in-process listener. The loopback
    /// address is reachable only because the policy names it as an explicit
    /// IP literal; no real network is involved.
    #[tokio::test]
    async fn proxy_forwards_plain_http_and_tunnels_connect_for_allowed_targets() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let mut heads = Vec::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut received = vec![0_u8; 4096];
                let read = socket.read(&mut received).await.unwrap();
                heads.push(String::from_utf8_lossy(&received[..read]).into_owned());
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
                socket.shutdown().await.unwrap();
            }
            heads
        });
        let policy = EgressPolicy::new(["127.0.0.1".to_string()], [], [address.port()]);

        let (plain_context, plain_decisions) = context(policy.clone(), vec![address]);
        let response = exchange(
            plain_context,
            &format!(
                "GET http://127.0.0.1:{}/path?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n",
                address.port()
            ),
        )
        .await;
        assert!(response.ends_with("ok"), "{response}");
        assert_eq!(plain_decisions.lock().unwrap()[0].denial, None);

        let (tunnel_context, tunnel_decisions) = context(policy, vec![address]);
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let served = tokio::spawn(handle_connection(server, tunnel_context));
        client
            .write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", address.port()).as_bytes())
            .await
            .unwrap();
        let mut established = [0_u8; 39];
        client.read_exact(&mut established).await.unwrap();
        assert!(established.starts_with(b"HTTP/1.1 200"));
        client.write_all(b"PING / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut tunneled = Vec::new();
        client.read_to_end(&mut tunneled).await.unwrap();
        assert!(tunneled.ends_with(b"ok"));
        drop(client);
        served.await.unwrap();
        assert_eq!(tunnel_decisions.lock().unwrap()[0].denial, None);

        let heads = origin.await.unwrap();
        assert!(
            heads[0].starts_with("GET /path?q=1 HTTP/1.1\r\n"),
            "{}",
            heads[0]
        );
        assert!(heads[0].contains("Connection: close\r\n"));
        assert!(!heads[0].to_ascii_lowercase().contains("proxy-connection"));
        assert!(heads[1].starts_with("PING / HTTP/1.1"));
    }
}
