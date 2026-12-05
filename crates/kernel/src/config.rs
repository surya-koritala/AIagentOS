//! Configuration management — TOML-based persistent config.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ProviderId;

pub mod legacy_env;

/// Per-token-class pricing in USD per 1,000 tokens.
///
/// `cached_input_usd_per_1k_tokens` applies only to the cached subset of
/// provider-reported input tokens. The remaining input tokens use
/// `input_usd_per_1k_tokens`, and completion tokens use
/// `output_usd_per_1k_tokens`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TokenPricing {
    pub input_usd_per_1k_tokens: f64,
    pub cached_input_usd_per_1k_tokens: f64,
    pub output_usd_per_1k_tokens: f64,
}

impl TokenPricing {
    pub(crate) fn blended(usd_per_1k_tokens: f64) -> Self {
        Self {
            input_usd_per_1k_tokens: usd_per_1k_tokens,
            cached_input_usd_per_1k_tokens: usd_per_1k_tokens,
            output_usd_per_1k_tokens: usd_per_1k_tokens,
        }
    }

    pub(crate) fn validate(self, location: &str) -> Result<(), String> {
        for (name, value) in [
            ("input_usd_per_1k_tokens", self.input_usd_per_1k_tokens),
            (
                "cached_input_usd_per_1k_tokens",
                self.cached_input_usd_per_1k_tokens,
            ),
            ("output_usd_per_1k_tokens", self.output_usd_per_1k_tokens),
        ] {
            if !value.is_finite() || value < 0.0 {
                return Err(format!(
                    "{location}.{name} must be a finite, non-negative USD price (got {value})"
                ));
            }
        }
        Ok(())
    }
}

/// Failure to read or validate an operator configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigLoadError {
    #[error("cannot read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config file {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },
    #[error("invalid budget configuration in {path}: {message}")]
    Budget { path: PathBuf, message: String },
    #[error("invalid scheduled-backup configuration in {path}: {message}")]
    Backup { path: PathBuf, message: String },
    #[error("invalid storage-encryption configuration in {path}: {message}")]
    StorageEncryption { path: PathBuf, message: String },
    #[error("invalid cluster-Raft configuration in {path}: {message}")]
    ClusterRaft { path: PathBuf, message: String },
    #[error("invalid embedding configuration in {path}: {message}")]
    Embeddings { path: PathBuf, message: String },
    #[error("invalid provider configuration in {path}: {message}")]
    Provider { path: PathBuf, message: String },
}

/// Whole-database encryption policy for the kernel-owned SQLite store.
///
/// The key file is operator-custodied and deliberately lives outside the data
/// directory and database backups. `required` prevents an omitted key path
/// from silently starting a production instance with plaintext persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct StorageEncryptionConfig {
    pub required: bool,
    pub key_path: Option<PathBuf>,
    /// Previous generations retained only for older encrypted backups.
    pub retired_key_paths: Vec<PathBuf>,
}

impl StorageEncryptionConfig {
    pub fn validate(&self) -> Result<(), String> {
        match self.key_path.as_deref() {
            Some(path) if !path.is_absolute() => Err(format!(
                "storage_encryption.key_path must be an absolute path (got {})",
                path.display()
            )),
            Some(path) => {
                let mut seen = std::collections::BTreeSet::new();
                seen.insert(path);
                for retired in &self.retired_key_paths {
                    if !retired.is_absolute() {
                        return Err(format!(
                            "storage_encryption.retired_key_paths entries must be absolute (got {})",
                            retired.display()
                        ));
                    }
                    if !seen.insert(retired) {
                        return Err(format!(
                            "storage encryption key path is configured more than once: {}",
                            retired.display()
                        ));
                    }
                }
                Ok(())
            }
            None if self.required => {
                Err("storage_encryption.key_path is required when encryption is required".into())
            }
            None if !self.retired_key_paths.is_empty() => {
                Err("storage_encryption.retired_key_paths require a current key_path".into())
            }
            None => Ok(()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.key_path.is_some()
    }
}

/// Operator policy for automatic, verified local backups.
///
/// The scheduler is disabled unless explicitly enabled. A configured root must
/// be absolute so daemon startup never makes backup placement depend on its
/// working directory. Remote replication remains an operator responsibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupScheduleConfig {
    pub enabled: bool,
    pub root: Option<PathBuf>,
    pub interval_seconds: u64,
    pub run_on_start: bool,
    pub keep_latest: usize,
    pub max_age_seconds: u64,
    /// Optional owner-only Ed25519 PKCS#8 key used by both scheduled and
    /// system-operator-created backups.
    pub signing_key_path: Option<PathBuf>,
    /// Stable public identifier recorded in signed manifests.
    pub signing_key_id: Option<String>,
}

impl Default for BackupScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            root: None,
            interval_seconds: 60 * 60,
            run_on_start: true,
            keep_latest: 24,
            max_age_seconds: 7 * 24 * 60 * 60,
            signing_key_path: None,
            signing_key_id: None,
        }
    }
}

impl BackupScheduleConfig {
    pub fn validate(&self) -> Result<(), String> {
        match (&self.signing_key_path, &self.signing_key_id) {
            (None, None) => {}
            (Some(path), Some(key_id)) => {
                if !path.is_absolute() {
                    return Err(format!(
                        "backup.signing_key_path must be an absolute path (got {})",
                        path.display()
                    ));
                }
                if key_id.is_empty()
                    || key_id.len() > 96
                    || !key_id.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
                {
                    return Err(
                        "backup.signing_key_id must be 1-96 ASCII letters, digits, '-', '_' or '.'"
                            .into(),
                    );
                }
            }
            _ => {
                return Err(
                    "backup.signing_key_path and backup.signing_key_id must be configured together"
                        .into(),
                )
            }
        }
        if let Some(root) = self.root.as_deref() {
            if !root.is_absolute() {
                return Err(format!(
                    "backup.root must be an absolute path (got {})",
                    root.display()
                ));
            }
        }
        if !self.enabled {
            return Ok(());
        }
        if self.root.is_none() {
            return Err("backup.root is required when scheduled backups are enabled".to_string());
        }
        if self.interval_seconds == 0 {
            return Err("backup.interval_seconds must be greater than zero".into());
        }
        if self.keep_latest == 0 {
            return Err("backup.keep_latest must be at least one".into());
        }
        if self.max_age_seconds == 0 {
            return Err("backup.max_age_seconds must be greater than zero".into());
        }
        if self.max_age_seconds < self.interval_seconds {
            return Err("backup.max_age_seconds must be at least backup.interval_seconds".into());
        }
        Ok(())
    }
}

/// One peer in the generation-fenced Raft transport catalog.
///
/// These values are copied into the quorum-versioned OpenRaft membership.
/// Exact server and client certificate fingerprints bind every transport role
/// to one node id in addition to the normal CA-backed TLS validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterRaftMemberConfig {
    pub node_id: u64,
    /// Durable application-level node UUID exposed by cluster membership and
    /// ownership APIs. This is distinct from OpenRaft's compact numeric id.
    pub application_node_id: String,
    /// Agent syscall endpoint published to SDK clients for this node.
    pub application_endpoint: String,
    /// Optional SHA-256 fingerprint of the certificate served by the agent
    /// syscall endpoint. This is intentionally separate from the Raft
    /// transport certificate because the two listeners may use different
    /// credentials, or the application listener may be loopback plaintext.
    #[serde(default)]
    pub application_tls_server_certificate_sha256: Option<String>,
    pub endpoint: String,
    pub server_name: String,
    pub tls_certificate_sha256: String,
    /// Additional server leaves accepted only during a bounded transport-trust
    /// overlap generation. The primary fingerprint above remains accepted.
    #[serde(default)]
    pub tls_certificate_sha256_overlap: Vec<String>,
    pub tls_client_certificate_sha256: String,
    /// Additional client leaves accepted only during a bounded transport-trust
    /// overlap generation. The primary fingerprint above remains accepted.
    #[serde(default)]
    pub tls_client_certificate_sha256_overlap: Vec<String>,
    /// Hex-encoded Ed25519 public key of the durable application node
    /// identity. The local entry must match `ClusterControl::identity()`.
    pub identity_public_key: String,
}

/// One application identity seeded when a Raft authority is first initialized.
/// The node id/public key stay immutable; endpoint and TLS fields name the
/// current challenged binding. Operators retain the identity list after
/// transport members are added or removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterAuthorityGenesisMemberConfig {
    pub application_node_id: String,
    pub application_endpoint: String,
    #[serde(default)]
    pub application_tls_server_certificate_sha256: Option<String>,
    pub identity_public_key: String,
}

/// Production daemon configuration for the authenticated OpenRaft runtime.
///
/// The runtime is disabled by default so existing single-node installations
/// remain compatible. Enabling it requires an exact generation-fenced
/// transport catalog and five absolute PEM paths. `voter_ids` selects a
/// non-empty subset; post-bootstrap voter and transport-trust changes advance
/// their separate generations exactly once and never together. `bootstrap`
/// may be used for a pristine cluster; on restart it verifies or resumes the
/// exact durable generation instead of creating a second cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterRaftConfig {
    pub enabled: bool,
    pub bootstrap: bool,
    pub node_id: u64,
    /// Canonical UUID shared by every voter and returned by the replicated
    /// membership API.
    pub authority_cluster_id: String,
    /// Application identity seed from the first successful authority
    /// initialization. Empty derives the seed from `members` for bootstrap and
    /// backward compatibility. Once transport membership diverges, every node
    /// must retain the original node-id/public-key list here while publishing
    /// each identity's current challenged endpoint/TLS binding.
    pub authority_genesis_members: Vec<ClusterAuthorityGenesisMemberConfig>,
    /// Complete current challenged application membership, including members
    /// no longer present in the Raft transport catalog. Empty derives this
    /// list from `members` while the two catalogs are still identical.
    pub authority_members: Vec<ClusterAuthorityGenesisMemberConfig>,
    pub listen_addr: String,
    pub cluster_name: String,
    /// Desired OpenRaft voter ids within the generation-fenced `members`
    /// catalog. An empty list preserves the legacy behavior in which every
    /// trusted member is a voter.
    pub voter_ids: Vec<u64>,
    /// Monotonic operator generation for changes to `voter_ids`. Generation
    /// zero is the bootstrap/legacy generation. A running cluster accepts only
    /// the next generation and persists its target digest in OpenRaft
    /// membership before changing quorum.
    pub voter_set_generation: u64,
    /// Monotonic generation for changes to the Raft transport catalog, peer
    /// leaf allowlists, or accepted CA bundle. Generation zero preserves the
    /// legacy single-leaf catalog. Trust and voter generations cannot advance
    /// in the same transition.
    pub transport_trust_generation: u64,
    /// Mandatory absolute expiration for any additional peer leaf or CA root
    /// accepted during a trust-overlap generation. Primary peer leaves remain
    /// valid after this instant; overlap leaves fail closed.
    pub transport_trust_overlap_not_after: Option<chrono::DateTime<chrono::Utc>>,
    pub members: Vec<ClusterRaftMemberConfig>,
    pub server_certificate_path: Option<PathBuf>,
    pub server_private_key_path: Option<PathBuf>,
    pub client_certificate_path: Option<PathBuf>,
    pub client_private_key_path: Option<PathBuf>,
    pub peer_ca_path: Option<PathBuf>,
    pub handshake_timeout_ms: u64,
    pub inbound_request_timeout_ms: u64,
    pub max_frame_bytes: usize,
    pub max_in_flight_connections: usize,
    pub heartbeat_interval_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub install_snapshot_timeout_ms: u64,
    pub max_payload_entries: u64,
}

impl Default for ClusterRaftConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bootstrap: false,
            node_id: 0,
            authority_cluster_id: String::new(),
            authority_genesis_members: Vec::new(),
            authority_members: Vec::new(),
            listen_addr: "127.0.0.1:8788".into(),
            cluster_name: "starlings".into(),
            voter_ids: Vec::new(),
            voter_set_generation: 0,
            transport_trust_generation: 0,
            transport_trust_overlap_not_after: None,
            members: Vec::new(),
            server_certificate_path: None,
            server_private_key_path: None,
            client_certificate_path: None,
            client_private_key_path: None,
            peer_ca_path: None,
            handshake_timeout_ms: 5_000,
            inbound_request_timeout_ms: 15_000,
            max_frame_bytes: 8 * 1024 * 1024,
            max_in_flight_connections: 128,
            heartbeat_interval_ms: 100,
            election_timeout_min_ms: 500,
            election_timeout_max_ms: 1_000,
            install_snapshot_timeout_ms: 10_000,
            max_payload_entries: 300,
        }
    }
}

impl ClusterRaftConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.bootstrap && !self.enabled {
            return Err("cluster_raft.bootstrap requires cluster_raft.enabled = true".into());
        }
        if !self.enabled {
            return Ok(());
        }
        if self.node_id == 0 {
            return Err("cluster_raft.node_id 0 is reserved".into());
        }
        let authority_cluster_id = uuid::Uuid::parse_str(&self.authority_cluster_id)
            .map_err(|_| "cluster_raft.authority_cluster_id must be a UUID".to_string())?;
        if authority_cluster_id.to_string() != self.authority_cluster_id {
            return Err(
                "cluster_raft.authority_cluster_id must use canonical lowercase UUID form".into(),
            );
        }
        let listen_addr = self
            .listen_addr
            .parse::<SocketAddr>()
            .map_err(|_| "cluster_raft.listen_addr must be a numeric IP:port value".to_string())?;
        if listen_addr.port() == 0 {
            return Err("cluster_raft.listen_addr port cannot be zero".into());
        }
        if self.cluster_name.trim().is_empty() || self.cluster_name.len() > 128 {
            return Err("cluster_raft.cluster_name must contain 1 to 128 bytes".into());
        }
        if self.members.is_empty() || self.members.len() > 31 {
            return Err("cluster_raft.members must contain 1 to 31 nodes".into());
        }

        for (name, value, maximum) in [
            ("handshake_timeout_ms", self.handshake_timeout_ms, 300_000),
            (
                "inbound_request_timeout_ms",
                self.inbound_request_timeout_ms,
                300_000,
            ),
            ("heartbeat_interval_ms", self.heartbeat_interval_ms, 60_000),
            (
                "election_timeout_min_ms",
                self.election_timeout_min_ms,
                600_000,
            ),
            (
                "election_timeout_max_ms",
                self.election_timeout_max_ms,
                600_000,
            ),
            (
                "install_snapshot_timeout_ms",
                self.install_snapshot_timeout_ms,
                3_600_000,
            ),
        ] {
            if value == 0 || value > maximum {
                return Err(format!(
                    "cluster_raft.{name} must be between 1 and {maximum}"
                ));
            }
        }
        if self.election_timeout_min_ms <= self.heartbeat_interval_ms {
            return Err(
                "cluster_raft.election_timeout_min_ms must exceed heartbeat_interval_ms".into(),
            );
        }
        if self.election_timeout_max_ms <= self.election_timeout_min_ms {
            return Err(
                "cluster_raft.election_timeout_max_ms must exceed election_timeout_min_ms".into(),
            );
        }
        if !(64 * 1024..=64 * 1024 * 1024).contains(&self.max_frame_bytes) {
            return Err("cluster_raft.max_frame_bytes must be between 65536 and 67108864".into());
        }
        if !(1..=16_384).contains(&self.max_in_flight_connections) {
            return Err(
                "cluster_raft.max_in_flight_connections must be between 1 and 16384".into(),
            );
        }
        if self.max_payload_entries == 0 || self.max_payload_entries > 1_000_000 {
            return Err("cluster_raft.max_payload_entries must be between 1 and 1000000".into());
        }

        for (name, path) in [
            (
                "server_certificate_path",
                self.server_certificate_path.as_deref(),
            ),
            (
                "server_private_key_path",
                self.server_private_key_path.as_deref(),
            ),
            (
                "client_certificate_path",
                self.client_certificate_path.as_deref(),
            ),
            (
                "client_private_key_path",
                self.client_private_key_path.as_deref(),
            ),
            ("peer_ca_path", self.peer_ca_path.as_deref()),
        ] {
            let path =
                path.ok_or_else(|| format!("cluster_raft.{name} is required when enabled"))?;
            if !path.is_absolute() {
                return Err(format!(
                    "cluster_raft.{name} must be an absolute path (got {})",
                    path.display()
                ));
            }
        }

        let mut node_ids = BTreeSet::new();
        let mut application_node_ids = BTreeSet::new();
        let mut application_endpoints = BTreeSet::new();
        let mut application_tls_fingerprints = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        let mut server_fingerprints = BTreeSet::new();
        let mut client_fingerprints = BTreeSet::new();
        let mut certificate_owners = HashMap::new();
        let mut identity_keys = BTreeSet::new();
        for member in &self.members {
            if member.node_id == 0 {
                return Err("cluster_raft member node_id 0 is reserved".into());
            }
            if !node_ids.insert(member.node_id) {
                return Err("cluster_raft contains a duplicate member node_id".into());
            }
            let application_node_id =
                uuid::Uuid::parse_str(&member.application_node_id).map_err(|_| {
                    "cluster_raft member application_node_id must be a UUID".to_string()
                })?;
            if application_node_id.to_string() != member.application_node_id {
                return Err(
                    "cluster_raft member application_node_id must use canonical lowercase UUID form"
                        .into(),
                );
            }
            validate_cluster_endpoint(&member.application_endpoint)?;
            if let Some(fingerprint) = member.application_tls_server_certificate_sha256.as_deref() {
                validate_cluster_fingerprint(
                    fingerprint,
                    "application_tls_server_certificate_sha256",
                )?;
                if !application_tls_fingerprints.insert(fingerprint) {
                    return Err(
                        "cluster_raft contains a duplicate application TLS server certificate fingerprint"
                            .into(),
                    );
                }
            }
            validate_cluster_endpoint(&member.endpoint)?;
            validate_cluster_server_name(&member.server_name)?;
            validate_cluster_fingerprint(&member.tls_certificate_sha256, "tls_certificate_sha256")?;
            validate_cluster_fingerprint(
                &member.tls_client_certificate_sha256,
                "tls_client_certificate_sha256",
            )?;
            if member.tls_certificate_sha256_overlap.len() > 7
                || member.tls_client_certificate_sha256_overlap.len() > 7
            {
                return Err(
                    "cluster_raft member transport certificate overlap cannot contain more than 7 additional leaves"
                        .into(),
                );
            }
            if self.transport_trust_generation == 0
                && (!member.tls_certificate_sha256_overlap.is_empty()
                    || !member.tls_client_certificate_sha256_overlap.is_empty())
            {
                return Err(
                    "cluster_raft generation-zero transport trust cannot contain overlap leaves"
                        .into(),
                );
            }
            let mut member_server_fingerprints = BTreeSet::new();
            for fingerprint in std::iter::once(member.tls_certificate_sha256.as_str()).chain(
                member
                    .tls_certificate_sha256_overlap
                    .iter()
                    .map(String::as_str),
            ) {
                validate_cluster_fingerprint(fingerprint, "tls_certificate_sha256")?;
                if !member_server_fingerprints.insert(fingerprint) {
                    return Err(
                        "cluster_raft member contains a duplicate server certificate fingerprint"
                            .into(),
                    );
                }
            }
            let mut member_client_fingerprints = BTreeSet::new();
            for fingerprint in std::iter::once(member.tls_client_certificate_sha256.as_str()).chain(
                member
                    .tls_client_certificate_sha256_overlap
                    .iter()
                    .map(String::as_str),
            ) {
                validate_cluster_fingerprint(fingerprint, "tls_client_certificate_sha256")?;
                if !member_client_fingerprints.insert(fingerprint) {
                    return Err(
                        "cluster_raft member contains a duplicate client certificate fingerprint"
                            .into(),
                    );
                }
            }
            if member.identity_public_key.len() != 64
                || !member
                    .identity_public_key
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(
                    "cluster_raft member identity_public_key must be a 32-byte Ed25519 key encoded as 64 lowercase hexadecimal characters".into(),
                );
            }
            if !application_node_ids.insert(member.application_node_id.as_str()) {
                return Err("cluster_raft contains a duplicate member application_node_id".into());
            }
            if !application_endpoints.insert(member.application_endpoint.as_str()) {
                return Err("cluster_raft contains a duplicate member application_endpoint".into());
            }
            if !endpoints.insert(member.endpoint.as_str()) {
                return Err("cluster_raft contains a duplicate member endpoint".into());
            }
            for fingerprint in &member_server_fingerprints {
                if !server_fingerprints.insert(*fingerprint) {
                    return Err(
                        "cluster_raft contains a duplicate server certificate fingerprint".into(),
                    );
                }
            }
            for fingerprint in &member_client_fingerprints {
                if !client_fingerprints.insert(*fingerprint) {
                    return Err(
                        "cluster_raft contains a duplicate client certificate fingerprint".into(),
                    );
                }
            }
            for fingerprint in member_server_fingerprints
                .iter()
                .chain(member_client_fingerprints.iter())
            {
                if certificate_owners
                    .insert(*fingerprint, member.node_id)
                    .is_some_and(|owner| owner != member.node_id)
                {
                    return Err(
                        "cluster_raft certificate fingerprint is assigned to multiple node ids"
                            .into(),
                    );
                }
            }
            if let Some(fingerprint) = member.application_tls_server_certificate_sha256.as_deref() {
                if certificate_owners
                    .insert(fingerprint, member.node_id)
                    .is_some_and(|owner| owner != member.node_id)
                {
                    return Err(
                        "cluster_raft certificate fingerprint is assigned to multiple node ids"
                            .into(),
                    );
                }
            }
            if !identity_keys.insert(member.identity_public_key.as_str()) {
                return Err("cluster_raft contains a duplicate member identity key".into());
            }
        }
        if self.authority_genesis_members.len() > 31 {
            return Err(
                "cluster_raft.authority_genesis_members cannot contain more than 31 members".into(),
            );
        }
        let mut genesis_node_ids = BTreeSet::new();
        let mut genesis_endpoints = BTreeSet::new();
        let mut genesis_tls_fingerprints = BTreeSet::new();
        let mut genesis_identity_keys = BTreeSet::new();
        for member in &self.authority_genesis_members {
            let application_node_id =
                uuid::Uuid::parse_str(&member.application_node_id).map_err(|_| {
                    "cluster_raft authority genesis application_node_id must be a UUID".to_string()
                })?;
            if application_node_id.to_string() != member.application_node_id {
                return Err(
                    "cluster_raft authority genesis application_node_id must use canonical lowercase UUID form"
                        .into(),
                );
            }
            validate_cluster_endpoint(&member.application_endpoint)?;
            if let Some(fingerprint) = member.application_tls_server_certificate_sha256.as_deref() {
                validate_cluster_fingerprint(
                    fingerprint,
                    "authority genesis application_tls_server_certificate_sha256",
                )?;
                if !genesis_tls_fingerprints.insert(fingerprint) {
                    return Err(
                        "cluster_raft authority genesis contains a duplicate application TLS fingerprint"
                            .into(),
                    );
                }
            }
            if member.identity_public_key.len() != 64
                || !member
                    .identity_public_key
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(
                    "cluster_raft authority genesis identity_public_key must be a 32-byte Ed25519 key encoded as 64 lowercase hexadecimal characters"
                        .into(),
                );
            }
            if !genesis_node_ids.insert(member.application_node_id.as_str())
                || !genesis_endpoints.insert(member.application_endpoint.as_str())
                || !genesis_identity_keys.insert(member.identity_public_key.as_str())
            {
                return Err(
                    "cluster_raft authority genesis contains a duplicate application identity or endpoint"
                        .into(),
                );
            }
        }
        if self.authority_members.len() > 31 {
            return Err(
                "cluster_raft.authority_members cannot contain more than 31 members".into(),
            );
        }
        let mut authority_node_ids = BTreeSet::new();
        let mut authority_endpoints = BTreeSet::new();
        let mut authority_tls_fingerprints = BTreeSet::new();
        let mut authority_identity_keys = BTreeSet::new();
        for member in &self.authority_members {
            let application_node_id =
                uuid::Uuid::parse_str(&member.application_node_id).map_err(|_| {
                    "cluster_raft authority member application_node_id must be a UUID".to_string()
                })?;
            if application_node_id.to_string() != member.application_node_id {
                return Err(
                    "cluster_raft authority member application_node_id must use canonical lowercase UUID form"
                        .into(),
                );
            }
            validate_cluster_endpoint(&member.application_endpoint)?;
            if let Some(fingerprint) = member.application_tls_server_certificate_sha256.as_deref() {
                validate_cluster_fingerprint(
                    fingerprint,
                    "authority member application_tls_server_certificate_sha256",
                )?;
                if !authority_tls_fingerprints.insert(fingerprint) {
                    return Err(
                        "cluster_raft authority members contain a duplicate application TLS fingerprint"
                            .into(),
                    );
                }
            }
            if member.identity_public_key.len() != 64
                || !member
                    .identity_public_key
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(
                    "cluster_raft authority member identity_public_key must be a 32-byte Ed25519 key encoded as 64 lowercase hexadecimal characters"
                        .into(),
                );
            }
            if !authority_node_ids.insert(member.application_node_id.as_str())
                || !authority_endpoints.insert(member.application_endpoint.as_str())
                || !authority_identity_keys.insert(member.identity_public_key.as_str())
            {
                return Err(
                    "cluster_raft authority members contain a duplicate application identity or endpoint"
                        .into(),
                );
            }
        }
        if !self.authority_members.is_empty() {
            for member in &self.members {
                let Some(authority_member) = self
                    .authority_members
                    .iter()
                    .find(|candidate| candidate.application_node_id == member.application_node_id)
                else {
                    return Err(
                        "cluster_raft transport member is absent from authority_members".into(),
                    );
                };
                if authority_member.application_endpoint != member.application_endpoint
                    || authority_member.application_tls_server_certificate_sha256
                        != member.application_tls_server_certificate_sha256
                    || authority_member.identity_public_key != member.identity_public_key
                {
                    return Err(
                        "cluster_raft transport member does not exactly match authority_members"
                            .into(),
                    );
                }
            }
        }
        if !self.authority_genesis_members.is_empty() {
            for genesis_member in &self.authority_genesis_members {
                let authority_identity = if self.authority_members.is_empty() {
                    self.members
                        .iter()
                        .find(|candidate| {
                            candidate.application_node_id == genesis_member.application_node_id
                        })
                        .map(|candidate| candidate.identity_public_key.as_str())
                } else {
                    self.authority_members
                        .iter()
                        .find(|candidate| {
                            candidate.application_node_id == genesis_member.application_node_id
                        })
                        .map(|candidate| candidate.identity_public_key.as_str())
                };
                if authority_identity != Some(genesis_member.identity_public_key.as_str()) {
                    return Err(
                        "cluster_raft authority genesis identity is absent from or conflicts with the complete authority membership"
                            .into(),
                    );
                }
            }
        }
        if self.bootstrap
            && (!self.authority_genesis_members.is_empty() || !self.authority_members.is_empty())
        {
            let exact_bootstrap_catalog = self.members.len()
                == self
                    .authority_genesis_members
                    .len()
                    .max(self.authority_members.len())
                && self.members.iter().all(|member| {
                    let genesis_matches = self.authority_genesis_members.is_empty()
                        || self.authority_genesis_members.iter().any(|candidate| {
                            candidate.application_node_id == member.application_node_id
                                && candidate.application_endpoint == member.application_endpoint
                                && candidate.application_tls_server_certificate_sha256
                                    == member.application_tls_server_certificate_sha256
                                && candidate.identity_public_key == member.identity_public_key
                        });
                    let authority_matches = self.authority_members.is_empty()
                        || self.authority_members.iter().any(|candidate| {
                            candidate.application_node_id == member.application_node_id
                                && candidate.application_endpoint == member.application_endpoint
                                && candidate.application_tls_server_certificate_sha256
                                    == member.application_tls_server_certificate_sha256
                                && candidate.identity_public_key == member.identity_public_key
                        });
                    genesis_matches && authority_matches
                });
            if !exact_bootstrap_catalog {
                return Err(
                    "cluster_raft bootstrap requires transport, authority, and immutable genesis members to match exactly"
                        .into(),
                );
            }
        }
        if !node_ids.contains(&self.node_id) {
            return Err("cluster_raft local node_id is absent from members".into());
        }
        let mut voter_ids = BTreeSet::new();
        for voter_id in &self.voter_ids {
            if *voter_id == 0 {
                return Err("cluster_raft voter_ids cannot contain reserved node id 0".into());
            }
            if !node_ids.contains(voter_id) {
                return Err(format!(
                    "cluster_raft voter id {voter_id} is absent from members"
                ));
            }
            if !voter_ids.insert(*voter_id) {
                return Err("cluster_raft voter_ids contains a duplicate node id".into());
            }
        }
        if self.desired_voter_ids().is_empty() {
            return Err("cluster_raft voter set cannot be empty".into());
        }
        let has_leaf_overlap = self.members.iter().any(|member| {
            !member.tls_certificate_sha256_overlap.is_empty()
                || !member.tls_client_certificate_sha256_overlap.is_empty()
        });
        match (has_leaf_overlap, self.transport_trust_overlap_not_after) {
            (true, None) => {
                return Err(
                    "cluster_raft transport certificate overlap requires transport_trust_overlap_not_after"
                        .into(),
                )
            }
            (false, Some(_)) if self.transport_trust_generation == 0 => {
                return Err(
                    "cluster_raft generation-zero transport trust cannot have an overlap expiration"
                        .into(),
                )
            }
            (true, Some(not_after)) => {
                let now = chrono::Utc::now();
                if not_after <= now {
                    return Err(
                        "cluster_raft transport trust overlap expiration must be in the future"
                            .into(),
                    );
                }
                if not_after > now + chrono::Duration::days(30) {
                    return Err(
                        "cluster_raft transport trust overlap cannot exceed 30 days".into(),
                    );
                }
            }
            (false, Some(not_after)) => {
                let now = chrono::Utc::now();
                if not_after <= now {
                    return Err(
                        "cluster_raft transport trust overlap expiration must be in the future"
                            .into(),
                    );
                }
                if not_after > now + chrono::Duration::days(30) {
                    return Err(
                        "cluster_raft transport trust overlap cannot exceed 30 days".into(),
                    );
                }
            }
            (false, None) => {}
        }
        Ok(())
    }

    pub(crate) fn desired_voter_ids(&self) -> BTreeSet<u64> {
        if self.voter_ids.is_empty() {
            self.members.iter().map(|member| member.node_id).collect()
        } else {
            self.voter_ids.iter().copied().collect()
        }
    }
}

fn validate_cluster_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty()
        || endpoint.len() > 512
        || endpoint.chars().any(char::is_whitespace)
        || endpoint.contains("://")
        || endpoint.contains('/')
    {
        return Err(
            "cluster_raft member endpoint must be a bounded host:port without a URL scheme".into(),
        );
    }
    let (_, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| "cluster_raft member endpoint must include a port".to_string())?;
    if port.parse::<u16>().ok().is_none_or(|parsed| parsed == 0) {
        return Err("cluster_raft member endpoint port must be between 1 and 65535".into());
    }
    Ok(())
}

fn validate_cluster_server_name(server_name: &str) -> Result<(), String> {
    if server_name.is_empty()
        || server_name.len() > 253
        || server_name.chars().any(char::is_whitespace)
        || server_name.contains("://")
        || server_name.contains('/')
    {
        return Err("cluster_raft member server_name is invalid".into());
    }
    Ok(())
}

fn validate_cluster_fingerprint(value: &str, field: &str) -> Result<(), String> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(format!(
            "cluster_raft member {field} must be 64 lowercase hexadecimal characters"
        ))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HuggingFaceApiMode {
    #[default]
    TextGeneration,
    ChatCompletions,
}

/// Default soft limit on tool definitions offered to a model per request.
pub const DEFAULT_MAX_OFFERED_TOOLS: usize = 25;

fn default_max_offered_tools() -> usize {
    DEFAULT_MAX_OFFERED_TOOLS
}

fn default_context_bytes_per_token() -> u32 {
    crate::connector::DEFAULT_CONTEXT_BYTES_PER_TOKEN
}

fn default_core_tools() -> Vec<String> {
    [
        "read_file",
        "write_file",
        "edit_file",
        "list_directory",
        "search_files",
        "create_directory",
        "run_command",
        "git_status",
        "git_diff",
        "http_get",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Settings for the provider selected by `llm_provider` (the `[provider]`
/// table). Every key is optional.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderSettings {
    /// Base URL of an OpenAI-compatible endpoint, including any `/v1`
    /// suffix. Required for `llm_provider = "openai-compatible"`; replaces
    /// the default address of the `glyd`, `openrouter`, `llamacpp` and
    /// `vllm` presets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Name of the environment variable that holds the API key. The key
    /// itself is never stored here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    /// How tools reach the model: `auto`, `native`, `json-schema` or
    /// `prompt`.
    pub tool_mode: crate::connector::ToolMode,
    /// Soft limit on tool definitions sent per request. When more tools are
    /// available, `core_tools` are kept and the rest are listed by name
    /// only. 0 disables the limit.
    #[serde(default = "default_max_offered_tools")]
    pub max_offered_tools: usize,
    /// Tools kept first when `max_offered_tools` applies.
    #[serde(default = "default_core_tools")]
    pub core_tools: Vec<String>,
    /// Assumed average bytes per token (1 to 8) when a model's context
    /// window is converted into the context budget, which is measured in
    /// serialized bytes. 1 can never overrun the window; larger values use
    /// more of it at the risk of the server truncating dense text.
    #[serde(default = "default_context_bytes_per_token")]
    pub context_bytes_per_token: u32,
    /// Explicit capability values for the configured model. They always win
    /// over discovered and default values.
    pub capabilities: crate::connector::CapabilityOverrides,
    /// Ask for explicit prompt-cache breakpoints where the serving model
    /// reports [`prompt_caching`](crate::connector::ProviderCapabilities::prompt_caching).
    /// On by default; it never sends breakpoints to a provider without them.
    #[serde(default = "default_true")]
    pub prompt_caching: bool,
    /// Reasoning effort (`low`, `medium` or `high`) asked of the model where
    /// it can take one. Unset keeps the provider's default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<crate::connector::ReasoningEffort>,
}

fn default_true() -> bool {
    true
}

impl Default for ProviderSettings {
    fn default() -> Self {
        Self {
            base_url: None,
            api_key_env: None,
            tool_mode: crate::connector::ToolMode::default(),
            max_offered_tools: default_max_offered_tools(),
            core_tools: default_core_tools(),
            context_bytes_per_token: default_context_bytes_per_token(),
            capabilities: crate::connector::CapabilityOverrides::default(),
            prompt_caching: true,
            reasoning_effort: None,
        }
    }
}

impl ProviderSettings {
    /// Validate operator-supplied values.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(base_url) = &self.base_url {
            if !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
                return Err("base_url must start with http:// or https://".into());
            }
        }
        if let Some(name) = &self.api_key_env {
            if name.is_empty()
                || !name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
            {
                return Err(
                    "api_key_env must name an environment variable (letters, digits, underscore)"
                        .into(),
                );
            }
        }
        if !(1..=8).contains(&self.context_bytes_per_token) {
            return Err("context_bytes_per_token must be between 1 and 8".into());
        }
        self.capabilities.validate()
    }

    /// The connector's tool-offering settings for this configuration.
    pub fn tool_settings(&self) -> crate::connector::ProviderToolSettings {
        crate::connector::ProviderToolSettings {
            tool_mode: self.tool_mode,
            max_offered_tools: self.max_offered_tools,
            core_tools: self.core_tools.clone(),
            context_bytes_per_token: self.context_bytes_per_token,
        }
    }
}

/// Application configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub llm_provider: String,
    pub default_model: String,
    /// Optional operator-owned embedding service. None keeps offline vectors.
    #[serde(default)]
    pub embeddings: Option<crate::memory_manager::HttpEmbeddingConfig>,
    #[serde(default)]
    pub provider_routing: HashMap<ProviderId, crate::connector::ProviderRoutingPolicy>,
    #[serde(default)]
    pub huggingface_api_mode: HuggingFaceApiMode,
    #[serde(default)]
    pub huggingface_base_url: Option<String>,
    /// Endpoint, tool-calling and capability settings for the configured
    /// provider. See `docs/PROVIDERS.md`.
    #[serde(default)]
    pub provider: ProviderSettings,
    pub api_keys: HashMap<ProviderId, String>,
    pub data_dir: PathBuf,
    #[serde(default)]
    pub setup_complete: bool,
    /// Azure OpenAI specific settings.
    #[serde(default)]
    pub azure_endpoint: Option<String>,
    #[serde(default)]
    pub azure_deployment: Option<String>,
    #[serde(default)]
    pub azure_api_version: Option<String>,
    /// Max characters to return from browse_url (default 16000).
    #[serde(default = "default_max_browse_chars")]
    pub max_browse_chars: usize,
    /// Older shorthand for `[web_search] provider = "searxng"`: any
    /// SearXNG-compatible JSON API (`GET <url>?q=<query>&format=json`), or a
    /// URL template containing `{query}`. Still honoured; setting it together
    /// with `[web_search]` is a boot error. The endpoint's host must also be
    /// in the agent's sandbox network allowlist.
    #[serde(default)]
    pub web_search_url: Option<String>,
    /// Search provider for the `web_search` tool (`[web_search]` table:
    /// `provider`, `endpoint`, `api_key_env`, `max_results`, `timeout_secs`).
    /// Unset (the default) leaves `web_search` unconfigured; no provider is
    /// the default. See `docs/TOOLS.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_search: Option<crate::web::WebSearchSettings>,
    /// Browser use (`browser_*` tools): off unless enabled here, with the
    /// executable path and the domain policy. See `docs/COMPUTER_CONTROL.md`.
    #[serde(default)]
    pub browser: crate::browser::BrowserSettings,
    /// Desktop control (`ui_*` tools): off unless enabled here, with the
    /// application allow-list, the session mode and the vision grounding
    /// provider. See `docs/COMPUTER_CONTROL.md`.
    #[serde(default)]
    pub desktop: crate::desktop::DesktopSettings,
    /// MCP servers whose tools agents may call (`[mcp]`, `[[mcp.servers]]`).
    /// stdio servers run only in the Linux process sandbox. See
    /// `docs/MCP.md`.
    #[serde(default)]
    pub mcp: crate::mcp::McpConfig,
    /// Permission profile assigned to agents created by the CLI. Drives both
    /// the syscall-gate capability set (`caps_for_profile`) and the resource
    /// broker's MAC-style access rules. Defaults to "standard" (read/write/
    /// create/list + network + process launch; destructive ops gated). Set to
    /// "read-only", "elevated", or "full-access" to widen/narrow.
    #[serde(default = "default_permission_profile")]
    pub permission_profile: String,
    /// Resource budgets (cgroup token quotas + rate limiter) applied to agents.
    #[serde(default)]
    pub budgets: BudgetConfig,
    /// Long-term memory: the prompt's memory block and whether responses are
    /// stored automatically (off by default). See `docs/MEMORY.md`.
    #[serde(default)]
    pub memory: crate::context::MemoryConfig,
    /// Skills: the prompt's skill list and whether loading a skill restricts
    /// the turn to the tools it declared. See `docs/SKILLS.md`.
    #[serde(default)]
    pub skills: crate::skills::SkillConfig,
    /// Mandatory Access Control: when true (the production default), the
    /// syscall gate's MAC stage enforces `mac_rules` (default-deny on no match).
    /// Setting this false is an explicit local-operator escape hatch and emits
    /// a startup warning. Agents are labelled
    /// `profile:<permission_profile>` at creation so rules can target them.
    #[serde(default = "default_mac_enforcing")]
    pub mac_enforcing: bool,
    /// MAC policy rules (subject/action/object/decision strings), consulted only
    /// when `mac_enforcing` is true. Operator notes:
    /// - Matching is default-DENY on no match, so include a trailing catch-all
    ///   `{subject="*", action="*", object="*", decision="allow"}` unless you
    ///   intend strict whitelist semantics. Enforcing with an empty `mac_rules`
    ///   denies everything for confined agents.
    /// - Subjects are `profile:<name>` where name is one of
    ///   read-only/standard/elevated/full-access.
    /// - Object matching is exact-or-`*` against a resource's label; until
    ///   per-path resource labels are wired, every resource is `unconfined`, so
    ///   use `object = "*"` (or `"unconfined"`).
    #[serde(default = "default_mac_rules")]
    pub mac_rules: Vec<crate::mac::PolicyRule>,
    /// Path to a declarative policy document (see `docs/POLICY.md`). When set,
    /// it is the source of truth and **supersedes** the inline
    /// `mac_enforcing`/`mac_rules`: the document's `enforcing` flag and its
    /// compiled rules are used instead. An unreadable or malformed policy file
    /// is a hard startup error (clear message + non-zero exit, never a silent
    /// fallback to permissive) — see [`Config::resolve_mac`].
    #[serde(default)]
    pub policy_file: Option<PathBuf>,
    /// Optional directory of declarative `*.toml` agent services. Definitions
    /// are parsed and dependency-validated atomically during kernel creation;
    /// the server starts them after provider registration.
    #[serde(default)]
    pub service_dir: Option<PathBuf>,
    /// Disabled-by-default automatic local backup and retention policy.
    #[serde(default)]
    pub backup: BackupScheduleConfig,
    /// Signed run receipts. See `docs/OBSERVABILITY.md`.
    #[serde(default)]
    pub receipts: ReceiptConfig,
    /// OpenTelemetry GenAI span export. Off by default. See
    /// `docs/OBSERVABILITY.md`.
    #[serde(default)]
    pub otel: OtelConfig,
    /// Optional whole-database SQLCipher encryption. Production profiles set
    /// `required = true` so missing key custody fails startup closed.
    #[serde(default)]
    pub storage_encryption: StorageEncryptionConfig,
    /// Disabled-by-default authenticated OpenRaft peer runtime.
    #[serde(default)]
    pub cluster_raft: ClusterRaftConfig,
    /// Native process sandbox: default isolation for agents (`filesystem`
    /// or `process`), network allow and deny lists, and escalation policy.
    /// See `docs/SANDBOX.md`.
    #[serde(default)]
    pub sandbox: crate::process_sandbox::ProcessSandboxSettings,
    /// Operator hooks (`[[hooks]]`): programs run in the process sandbox
    /// before and after tool calls, at turn end and at session start. See
    /// `docs/HOOKS.md`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<crate::hooks::HookSpec>,
    /// Also run hooks declared by the agent's workspace in
    /// `.starlings/hooks.toml`. Off by default: a repository is untrusted
    /// content.
    #[serde(default)]
    pub allow_workspace_hooks: bool,
    /// Settings for the user-space orchestrator (the `harness` crate). The
    /// kernel only carries them; it enforces the approval boundary whatever
    /// they say. See `docs/HARNESS.md`.
    #[serde(default)]
    pub orchestrator: OrchestratorSettings,
    /// `[models]`: additional models of the configured provider.
    #[serde(default)]
    pub models: ModelsSettings,
    /// `[project_instructions]`: `AGENTS.md` / `CLAUDE.md` guidance in the
    /// system prompt.
    #[serde(default)]
    pub project_instructions: ProjectInstructionSettings,
}

/// Provider id under which the auxiliary model of `[models] auxiliary` is
/// registered. `[orchestrator.verifier] provider` may name it.
pub const AUXILIARY_PROVIDER_ID: &str = "auxiliary";

/// `[models]`: models besides `default_model`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModelsSettings {
    /// A smaller model of the same provider for routine requests: the
    /// orchestrator's triage and the closing summary of a budget stop. It is
    /// registered as provider [`AUXILIARY_PROVIDER_ID`]; budgets, receipts
    /// and the syscall gate apply to it as to any model.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auxiliary: Option<String>,
}

impl ModelsSettings {
    /// The auxiliary model, when one is named.
    pub fn auxiliary(&self) -> Option<&str> {
        self.auxiliary
            .as_deref()
            .map(str::trim)
            .filter(|model| !model.is_empty())
    }
}

/// Default bound on project-instruction text placed in a system prompt.
pub const DEFAULT_PROJECT_INSTRUCTIONS_MAX_BYTES: usize = 32 * 1024;

/// `[project_instructions]`: loading `AGENTS.md` (or `CLAUDE.md`) files
/// into the system prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectInstructionSettings {
    /// Load the files (on by default).
    pub enabled: bool,
    /// Most bytes of file text placed in the prompt, across all files.
    pub max_bytes: usize,
}

impl Default for ProjectInstructionSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: DEFAULT_PROJECT_INSTRUCTIONS_MAX_BYTES,
        }
    }
}

/// `[orchestrator]`: how the user-space orchestrator behaves. Every field is
/// optional; an absent section leaves the orchestrator off.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OrchestratorSettings {
    /// Route first-party surfaces through the orchestrator by default.
    pub enabled: bool,
    /// `auto` (triage each request), `direct`, `light` or `full`.
    pub mode: Option<String>,
    /// `never` (default), `read_only_plans` or `always`.
    pub auto_approve: Option<String>,
    /// How deep sub-agents may nest.
    pub max_depth: Option<u32>,
    /// Sub-agents one agent may run at a time.
    pub max_fan_out: Option<u32>,
    /// Repair rounds after a failed verification (default 2; 0 disables
    /// repairs).
    pub max_repair_rounds: Option<u32>,
    /// Longest the orchestrator waits for a rate-limit window before it
    /// gives up, in seconds (default 120; 0 never waits).
    pub max_rate_limit_wait_secs: Option<u64>,
    /// `[orchestrator.verifier]`: the independent verifier.
    pub verifier: VerifierSettings,
}

/// `[orchestrator.verifier]`: the agent that checks the done-contract.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerifierSettings {
    /// Provider the verifier runs on; the worker's when unset.
    pub provider: Option<String>,
    /// Model the verifier must be served by. A provider serves one
    /// configured model, so this is checked against the provider, not
    /// selected: a mismatch leaves the model-judged checks not verified.
    pub model: Option<String>,
    /// Let the verifier run the commands the done-contract declares
    /// (`command_succeeds`, `tests_pass`). Off by default. Even when on, a
    /// command runs only if the contract was part of the approved plan, on a
    /// private copy of the workspace, without network.
    pub allow_commands: bool,
    /// Model rounds the verifier may take.
    pub max_steps: Option<u32>,
    /// Provider tokens the verifier may use.
    pub max_tokens: Option<u32>,
    /// Wall-clock seconds the verifier may take.
    pub wall_time_secs: Option<u64>,
}

/// Resource budgets applied at agent creation and to the shared rate limiter.
///
/// `agent_tokens_per_min` bounds a non-`full-access` agent's per-minute provider
/// token spend (0 = unlimited); `full-access` agents are unlimited and
/// `elevated` gets a wider budget. `tenant_tokens_per_min` independently bounds
/// each tenant. `rpm`/`tpm`/`max_concurrent` configure provider-wide limits,
/// while `max_waiting_turns` bounds queued turns before overload is rejected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetConfig {
    #[serde(default = "default_agent_tokens_per_min")]
    pub agent_tokens_per_min: u64,
    /// Maximum provider tokens charged to one tenant in a fixed Unix-minute
    /// epoch. `0` means unlimited. Kept separate from provider-wide `tpm` so
    /// tenant isolation remains meaningful when several tenants share a
    /// kernel.
    #[serde(default)]
    pub tenant_tokens_per_min: u64,
    /// Maximum cumulative tool calls in one logical agent turn. This count is
    /// carried through pause/resume checkpoints and resets for the next user
    /// turn. `0` means unlimited.
    #[serde(default)]
    pub max_tool_calls: u32,
    /// Maximum model rounds ("steps") in one agent turn. Each step is one
    /// model call plus the tool calls it requests. Must be greater than zero.
    #[serde(default = "default_max_steps")]
    pub max_steps: u32,
    /// Wall-clock budget for one whole agent turn, in seconds. It is checked
    /// before each model round and before each tool call, so a step already in
    /// flight finishes first. `0` means unlimited.
    #[serde(default)]
    pub max_turn_seconds: u64,
    /// Malformed tool calls (arguments that are not a JSON object) answered
    /// with an explanatory tool result in one turn. The next one ends the turn
    /// with an error. `0` fails the turn on the first malformed call.
    #[serde(default = "default_max_malformed_tool_calls")]
    pub max_malformed_tool_calls: u32,
    /// When a turn stops at `max_steps`, `max_tool_calls`, or
    /// `max_turn_seconds`, make one final model call with no tools offered to
    /// summarise what was done and what remains. Set to `false` to return a
    /// fixed message without the extra call.
    #[serde(default = "default_summarize_on_budget_stop")]
    pub summarize_on_budget_stop: bool,
    /// Model-written compaction. When a turn would exceed
    /// `max_context_tokens`, the oldest messages are spilled losslessly as
    /// before and the agent's provider then summarises the spilled span into
    /// a summary of at most this many tokens (the kernel's conservative
    /// estimate, about one per byte) that replaces the spill reference. The
    /// call is charged to the agent. `0` keeps compaction lossless-only. See
    /// `docs/CONTEXT_PRESSURE.md`.
    #[serde(default = "default_compaction_summary_max_tokens")]
    pub compaction_summary_max_tokens: u32,
    /// Maximum tool calls that may execute concurrently for one agent's
    /// cgroup. This is independent from the cumulative per-turn limit above;
    /// `0` means unlimited.
    #[serde(default)]
    pub max_concurrent_tool_calls: u32,
    #[serde(default = "default_max_context_tokens")]
    pub max_context_tokens: u64,
    /// Maximum concurrently admitted active-prompt tokens for one tenant.
    /// This is independent from the durable per-agent prompt compaction bound.
    /// `0` means unlimited.
    #[serde(default = "default_tenant_max_context_tokens")]
    pub tenant_max_context_tokens: u64,
    /// Maximum concurrently admitted active-prompt tokens across the kernel.
    /// `0` means unlimited.
    #[serde(default = "default_global_max_context_tokens")]
    pub global_max_context_tokens: u64,
    /// Maximum durable context bytes owned by one agent across conversations,
    /// spills, embeddings, snapshots, and generation checkpoints.
    #[serde(default = "default_max_context_storage_bytes")]
    pub max_context_storage_bytes: u64,
    /// Maximum durable context bytes owned by one tenant. `0` means unlimited.
    #[serde(default = "default_tenant_max_context_storage_bytes")]
    pub tenant_max_context_storage_bytes: u64,
    /// Maximum durable context bytes across the kernel. `0` means unlimited.
    #[serde(default = "default_global_max_context_storage_bytes")]
    pub global_max_context_storage_bytes: u64,
    /// Retention window for durable context spills. Expired spills are removed
    /// before quota accounting and cannot be paged in.
    #[serde(default = "default_context_spill_retention_seconds")]
    pub context_spill_retention_seconds: u64,
    /// Provider-enforced maximum completion/new tokens for each LLM attempt.
    /// The kernel reserves this allowance together with the complete prompt
    /// estimate before I/O, preventing a conforming built-in provider response
    /// from crossing a bounded RPM/TPM/cgroup admission ceiling.
    #[serde(default = "default_max_output_tokens_per_request")]
    pub max_output_tokens_per_request: u32,
    #[serde(default = "default_rpm")]
    pub rpm: u32,
    #[serde(default = "default_tpm")]
    pub tpm: u64,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: u32,
    /// Maximum turns allowed to wait behind `max_concurrent` active turns.
    /// `0` uses the compatibility default: 64 waiters per active turn, with a
    /// minimum of 64. Configure an explicit finite value in production so the
    /// overload envelope is intentional and can be qualified.
    #[serde(default)]
    pub max_waiting_turns: u32,
    /// Hard cumulative USD spend ceiling across all agents (0.0 = unlimited).
    /// Enforced by [`crate::budget::BudgetEnforcer`] on the LLM path.
    #[serde(default)]
    pub max_usd: f64,
    /// Hard cumulative USD ceiling per agent (0.0 = unlimited).
    #[serde(default)]
    pub per_agent_max_usd: f64,
    /// Hard cumulative USD ceiling per tenant (0.0 = unlimited). Tenant spend
    /// remains cumulative when an individual agent is deleted or restarted.
    #[serde(default)]
    pub per_tenant_max_usd: f64,
    /// Default blended price in USD per 1000 tokens, used to cost LLM responses
    /// (0.0 = free → the USD ceilings never trigger). Per-provider overrides go
    /// in `provider_pricing`.
    #[serde(default)]
    pub usd_per_1k_tokens: f64,
    /// Per-provider price overrides (provider id → USD per 1000 tokens).
    #[serde(default)]
    pub provider_pricing: HashMap<ProviderId, f64>,
    /// Detailed fallback pricing used when no provider/model or legacy
    /// provider-specific price exists.
    #[serde(default)]
    pub default_token_pricing: Option<TokenPricing>,
    /// Detailed per-provider prices.
    #[serde(default)]
    pub provider_token_pricing: HashMap<ProviderId, TokenPricing>,
    /// Detailed per-provider, per-model prices. The outer key is the provider
    /// id and the inner key is the model id reported by its LLM session.
    #[serde(default)]
    pub provider_model_token_pricing: HashMap<ProviderId, HashMap<String, TokenPricing>>,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            agent_tokens_per_min: default_agent_tokens_per_min(),
            tenant_tokens_per_min: 0,
            max_tool_calls: 0,
            max_steps: default_max_steps(),
            max_turn_seconds: 0,
            max_malformed_tool_calls: default_max_malformed_tool_calls(),
            summarize_on_budget_stop: true,
            compaction_summary_max_tokens: default_compaction_summary_max_tokens(),
            max_concurrent_tool_calls: 0,
            max_context_tokens: default_max_context_tokens(),
            tenant_max_context_tokens: default_tenant_max_context_tokens(),
            global_max_context_tokens: default_global_max_context_tokens(),
            max_context_storage_bytes: default_max_context_storage_bytes(),
            tenant_max_context_storage_bytes: default_tenant_max_context_storage_bytes(),
            global_max_context_storage_bytes: default_global_max_context_storage_bytes(),
            context_spill_retention_seconds: default_context_spill_retention_seconds(),
            max_output_tokens_per_request: default_max_output_tokens_per_request(),
            rpm: default_rpm(),
            tpm: default_tpm(),
            max_concurrent: default_max_concurrent(),
            max_waiting_turns: 0,
            max_usd: 0.0,
            per_agent_max_usd: 0.0,
            per_tenant_max_usd: 0.0,
            usd_per_1k_tokens: 0.0,
            provider_pricing: HashMap::new(),
            default_token_pricing: None,
            provider_token_pricing: HashMap::new(),
            provider_model_token_pricing: HashMap::new(),
        }
    }
}

impl BudgetConfig {
    /// Validate detailed pricing before a kernel can admit work.
    ///
    /// All monetary configuration is strict because accepting a malformed
    /// entry and treating it as free or unlimited could silently bypass a
    /// configured USD ceiling. Low-level legacy constructors retain their
    /// historical clamping behavior, but config-backed startup never does.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_steps == 0 {
            return Err("max_steps must be greater than zero".into());
        }
        if self.max_output_tokens_per_request == 0 {
            return Err(
                "max_output_tokens_per_request must be greater than zero so bounded token quotas can reserve a provider-enforced completion allowance"
                    .into(),
            );
        }
        if self.context_spill_retention_seconds == 0 {
            return Err(
                "context_spill_retention_seconds must be greater than zero; use storage limits and explicit deletion instead of disabling retention"
                    .into(),
            );
        }
        for (name, value) in [
            ("max_usd", self.max_usd),
            ("per_agent_max_usd", self.per_agent_max_usd),
            ("per_tenant_max_usd", self.per_tenant_max_usd),
            ("usd_per_1k_tokens", self.usd_per_1k_tokens),
        ] {
            if !value.is_finite() || value < 0.0 {
                return Err(format!(
                    "{name} must be a finite, non-negative USD value (got {value})"
                ));
            }
        }
        for (provider, price) in &self.provider_pricing {
            if provider.trim().is_empty() {
                return Err("provider_pricing contains an empty provider id".to_string());
            }
            if !price.is_finite() || *price < 0.0 {
                return Err(format!(
                    "provider_pricing.{provider} must be a finite, non-negative USD price (got {price})"
                ));
            }
        }
        if let Some(pricing) = self.default_token_pricing {
            pricing.validate("default_token_pricing")?;
        }
        for (provider, pricing) in &self.provider_token_pricing {
            if provider.trim().is_empty() {
                return Err("provider_token_pricing contains an empty provider id".to_string());
            }
            pricing.validate(&format!("provider_token_pricing.{provider}"))?;
        }
        for (provider, models) in &self.provider_model_token_pricing {
            if provider.trim().is_empty() {
                return Err(
                    "provider_model_token_pricing contains an empty provider id".to_string()
                );
            }
            for (model, pricing) in models {
                if model.trim().is_empty() {
                    return Err(format!(
                        "provider_model_token_pricing.{provider} contains an empty model id"
                    ));
                }
                pricing.validate(&format!("provider_model_token_pricing.{provider}.{model}"))?;
            }
        }
        Ok(())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            llm_provider: "azure-openai".to_string(),
            default_model: "gpt-4o".to_string(),
            embeddings: None,
            provider_routing: HashMap::new(),
            huggingface_api_mode: HuggingFaceApiMode::default(),
            huggingface_base_url: None,
            provider: ProviderSettings::default(),
            api_keys: HashMap::new(),
            data_dir: default_data_dir(),
            setup_complete: false,
            azure_endpoint: None,
            azure_deployment: None,
            azure_api_version: None,
            max_browse_chars: default_max_browse_chars(),
            web_search_url: None,
            web_search: None,
            browser: crate::browser::BrowserSettings::default(),
            desktop: crate::desktop::DesktopSettings::default(),
            mcp: crate::mcp::McpConfig::default(),
            permission_profile: default_permission_profile(),
            budgets: BudgetConfig::default(),
            memory: crate::context::MemoryConfig::default(),
            skills: crate::skills::SkillConfig::default(),
            mac_enforcing: default_mac_enforcing(),
            mac_rules: default_mac_rules(),
            policy_file: None,
            service_dir: None,
            backup: BackupScheduleConfig::default(),
            receipts: ReceiptConfig::default(),
            otel: OtelConfig::default(),
            storage_encryption: StorageEncryptionConfig::default(),
            cluster_raft: ClusterRaftConfig::default(),
            sandbox: crate::process_sandbox::ProcessSandboxSettings::default(),
            hooks: Vec::new(),
            allow_workspace_hooks: false,
            orchestrator: OrchestratorSettings::default(),
            models: ModelsSettings::default(),
            project_instructions: ProjectInstructionSettings::default(),
        }
    }
}

/// Signed run-receipt settings (`[receipts]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReceiptConfig {
    /// Embed short redacted previews of the user message, tool arguments,
    /// tool results and final output in each receipt. Off by default: a
    /// receipt then carries digests only. Previews are sensitive.
    pub include_content: bool,
    /// Ed25519 PKCS#8 signing key mounted from a secret store, outside the
    /// data directory. Unset keeps `receipt-signing-key.pk8` in the data
    /// directory (created on first use). The file must not be accessible to
    /// other users; it is never created or changed. See
    /// `docs/OBSERVABILITY.md`.
    pub signing_key_path: Option<PathBuf>,
}

/// OpenTelemetry span export settings (`[otel]`).
///
/// Export is off unless `enabled` is true. The standard environment variables
/// override the file: `OTEL_EXPORTER_OTLP_ENDPOINT` (which also enables
/// export when set), `OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_SERVICE_NAME`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OtelConfig {
    /// Export spans.
    pub enabled: bool,
    /// OTLP/HTTP base endpoint, for example `http://localhost:4318`. Spans
    /// are posted to `<endpoint>/v1/traces`.
    pub endpoint: Option<String>,
    /// Extra request headers (for example collector credentials). Prefer
    /// `OTEL_EXPORTER_OTLP_HEADERS` so secrets stay out of the config file.
    pub headers: std::collections::BTreeMap<String, String>,
    /// `service.name` resource attribute. Defaults to `starlings`.
    pub service_name: Option<String>,
    /// Record prompts, completions, tool arguments and tool results on spans.
    /// Off by default; this sends conversation content to the collector.
    pub capture_content: bool,
    /// Spans buffered for export; further spans are dropped while full.
    pub max_queue_size: usize,
    /// Per-export HTTP timeout.
    pub export_timeout_seconds: u64,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            headers: std::collections::BTreeMap::new(),
            service_name: None,
            capture_content: false,
            max_queue_size: 2048,
            export_timeout_seconds: 10,
        }
    }
}

fn default_max_browse_chars() -> usize {
    16000
}

fn default_permission_profile() -> String {
    "standard".to_string()
}

fn default_mac_enforcing() -> bool {
    true
}

/// Baseline enforcing policy. Capabilities remain the first authorization
/// stage; this MAC policy adds a second, profile-labelled allow-list with a
/// default-deny fallthrough. Destructive deletion is deliberately limited to
/// elevated/full-access, and unknown profiles match no rule.
fn default_mac_rules() -> Vec<crate::mac::PolicyRule> {
    use crate::mac::PolicyRule;

    let mut rules = Vec::new();
    for action in ["read", "ipc"] {
        rules.push(PolicyRule {
            subject: "profile:read-only".into(),
            action: action.into(),
            object: "*".into(),
            decision: "allow".into(),
        });
    }
    for profile in ["standard", "elevated"] {
        for action in ["read", "write", "net", "exec", "ipc"] {
            rules.push(PolicyRule {
                subject: format!("profile:{profile}"),
                action: action.into(),
                object: "*".into(),
                decision: "allow".into(),
            });
        }
    }
    rules.push(PolicyRule {
        subject: "profile:elevated".into(),
        action: "delete".into(),
        object: "*".into(),
        decision: "allow".into(),
    });
    rules.push(PolicyRule {
        subject: "profile:full-access".into(),
        action: "*".into(),
        object: "*".into(),
        decision: "allow".into(),
    });
    rules
}

fn default_summarize_on_budget_stop() -> bool {
    true
}

fn default_compaction_summary_max_tokens() -> u32 {
    2_048
}

fn default_max_steps() -> u32 {
    crate::execution::DEFAULT_MAX_STEPS
}

fn default_max_malformed_tool_calls() -> u32 {
    crate::execution::DEFAULT_MAX_MALFORMED_TOOL_CALLS
}

/// Per-agent token budget per minute. Sized from the live acceptance
/// transcripts: one orchestrated model request was charged 17,000 to 60,000
/// estimated tokens (prompt, offered tools and the output allowance), so the
/// earlier 50,000 admitted about one request a minute and refused a single
/// large one outright. A re-run at 200,000 still waited five times, with the
/// agent asking for about 260,000 a minute at its peak. 300,000 admits that
/// and every request the default context bound (`max_context_tokens` plus
/// the output allowance) can produce, while still bounding a runaway agent.
fn default_agent_tokens_per_min() -> u64 {
    300_000
}

fn default_max_context_tokens() -> u64 {
    65_536
}

fn default_tenant_max_context_tokens() -> u64 {
    262_144
}

fn default_global_max_context_tokens() -> u64 {
    1_048_576
}

fn default_max_context_storage_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_tenant_max_context_storage_bytes() -> u64 {
    512 * 1024 * 1024
}

fn default_global_max_context_storage_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

fn default_context_spill_retention_seconds() -> u64 {
    30 * 24 * 60 * 60
}

fn default_rpm() -> u32 {
    60
}

/// Provider-wide token budget per minute: three agents (the default
/// `max_concurrent`) each at the default per-agent budget.
fn default_tpm() -> u64 {
    900_000
}

fn default_max_concurrent() -> u32 {
    3
}

fn default_max_output_tokens_per_request() -> u32 {
    4_096
}

impl Config {
    /// Resolve the effective MAC configuration `(enforcing, rules)`.
    ///
    /// When `policy_file` is set it is the source of truth: the file is read,
    /// parsed/validated as a [`crate::policy::PolicyDocument`], and its
    /// `enforcing` flag + compiled rules are returned — superseding the inline
    /// `mac_enforcing`/`mac_rules`. An unreadable or malformed policy file is a
    /// hard error so startup fails loudly with a clear message rather than
    /// silently dropping to permissive mode. With no `policy_file`, inline rules
    /// are validated for canonical action/decision labels and non-empty
    /// selectors before they are returned.
    pub fn resolve_mac(&self) -> Result<(bool, Vec<crate::mac::PolicyRule>), String> {
        match &self.policy_file {
            Some(path) => {
                let content = read_configuration_text(path)
                    .map_err(|e| format!("cannot read policy file {}: {e}", path.display()))?;
                let doc = crate::policy::PolicyDocument::from_toml(&content)
                    .map_err(|e| format!("invalid policy file {}: {e}", path.display()))?;
                Ok((doc.enforcing, doc.compile()))
            }
            None => {
                crate::policy::validate_engine_rules(&self.mac_rules)?;
                Ok((self.mac_enforcing, self.mac_rules.clone()))
            }
        }
    }

    /// Load config from the default path, or create default if missing.
    ///
    /// # Panics
    ///
    /// Panics when an existing config cannot be read, parsed, or validated.
    /// Production entry points should prefer [`Config::try_load`] to surface a
    /// clean startup error.
    pub fn load() -> Self {
        let path = config_file_path();
        Self::load_from(&path)
    }

    /// Strictly load config from the default path.
    ///
    /// A missing file still means first-run defaults. Other I/O failures,
    /// malformed TOML, and invalid detailed budget pricing are returned to the
    /// caller so production startup cannot silently fall back to free pricing.
    pub fn try_load() -> Result<Self, ConfigLoadError> {
        let path = config_file_path();
        Self::try_load_from(&path)
    }

    /// Load config from a specific path.
    pub fn load_from(path: &Path) -> Self {
        Self::try_load_from(path)
            .unwrap_or_else(|error| panic!("configuration must be valid: {error}"))
    }

    /// Parse and validate TOML supplied by an API caller.
    pub fn from_toml(content: &str) -> Result<Self, ConfigLoadError> {
        Self::from_toml_at(content, Path::new("<inline>"))
    }

    /// Strictly load config from `path`; see [`Config::try_load`].
    pub fn try_load_from(path: &Path) -> Result<Self, ConfigLoadError> {
        let content = match read_configuration_text(path) {
            Ok(content) => content,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => {
                return Err(ConfigLoadError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        Self::from_toml_at(&content, path)
    }

    fn from_toml_at(content: &str, path: &Path) -> Result<Self, ConfigLoadError> {
        let config: Self = toml::from_str(content).map_err(|source| ConfigLoadError::Parse {
            path: path.to_path_buf(),
            source: Box::new(source),
        })?;
        config
            .budgets
            .validate()
            .map_err(|message| ConfigLoadError::Budget {
                path: path.to_path_buf(),
                message,
            })?;
        config
            .backup
            .validate()
            .map_err(|message| ConfigLoadError::Backup {
                path: path.to_path_buf(),
                message,
            })?;
        config
            .provider
            .validate()
            .map_err(|message| ConfigLoadError::Provider {
                path: path.to_path_buf(),
                message,
            })?;
        config.storage_encryption.validate().map_err(|message| {
            ConfigLoadError::StorageEncryption {
                path: path.to_path_buf(),
                message,
            }
        })?;
        config
            .cluster_raft
            .validate()
            .map_err(|message| ConfigLoadError::ClusterRaft {
                path: path.to_path_buf(),
                message,
            })?;
        if let Some(embedding) = &config.embeddings {
            embedding
                .validate()
                .map_err(|error| ConfigLoadError::Embeddings {
                    path: path.to_path_buf(),
                    message: error.to_string(),
                })?;
        }
        Ok(config)
    }

    /// Save config to the default path.
    pub fn save(&self) -> Result<(), std::io::Error> {
        let path = config_file_path();
        self.save_to(&path)
    }

    /// Save config to a specific path.
    pub fn save_to(&self, path: &Path) -> Result<(), std::io::Error> {
        self.budgets.validate().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid budget configuration: {error}"),
            )
        })?;
        self.backup.validate().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid scheduled-backup configuration: {error}"),
            )
        })?;
        self.storage_encryption.validate().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid storage-encryption configuration: {error}"),
            )
        })?;
        self.cluster_raft.validate().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid cluster-Raft configuration: {error}"),
            )
        })?;
        if let Some(embedding) = &self.embeddings {
            embedding
                .validate()
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
        }
        let content = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        if let Some(parent) = path.parent() {
            #[cfg(not(windows))]
            std::fs::create_dir_all(parent)?;
            #[cfg(windows)]
            crate::windows_private_fs::ensure_directory(parent)?;
            // Best effort: an operator-owned directory we cannot chmod must not
            // turn a successful save into a failure. The file mode below is the
            // load-bearing control.
            let _ = set_owner_only_directory(parent);
        }
        write_owner_only_atomic(path, content.as_bytes())
    }

    /// Get API key for a provider.
    pub fn get_api_key(&self, provider: &str) -> Option<&str> {
        self.api_keys.get(provider).map(|s| s.as_str())
    }

    /// Set API key for a provider.
    pub fn set_api_key(&mut self, provider: &str, key: String) {
        self.api_keys.insert(provider.to_string(), key);
    }
}

/// Read operator configuration without following Windows reparse objects.
fn read_configuration_text(path: &Path) -> std::io::Result<String> {
    #[cfg(windows)]
    {
        use std::io::Read;
        let mut file = crate::windows_private_fs::open_read(path, false)?;
        let mut content = String::new();
        file.read_to_string(&mut content)?;
        Ok(content)
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string(path)
    }
}

/// Write `contents` to `path` so only the owner can read it.
///
/// The configuration file carries cleartext provider API keys, so it gets the
/// same owner-only treatment as every other secret file in the tree. The mode
/// is applied at create time so a new key is never briefly world-readable, and
/// reapplied afterwards so a file left at the default umask by an older build
/// is repaired on the next save.
///
/// Windows creates a protected current-user DACL before writing and publishes
/// replacements with a same-directory write-through rename.
#[cfg(unix)]
pub fn write_owner_only_atomic(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let existing = match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "operator file must be a regular current-user-owned object",
                ));
            }
            let file = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(path)?;
            let opened = file.metadata()?;
            if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "operator file changed before protection",
                ));
            }
            // Tighten the old object before any new secret bytes are written.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            Some(opened)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let stage = parent.join(format!(
        ".starlings-operator-{}.stage",
        uuid::Uuid::new_v4()
    ));
    let result = (|| {
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&stage)?;
        output.write_all(contents)?;
        output.sync_all()?;
        drop(output);
        match (existing.as_ref(), std::fs::symlink_metadata(path)) {
            (Some(previous), Ok(current))
                if current.is_file()
                    && current.uid() == unsafe { libc::geteuid() }
                    && previous.dev() == current.dev()
                    && previous.ino() == current.ino() => {}
            (None, Err(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "operator file changed before publication",
                ))
            }
        }
        std::fs::rename(&stage, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&stage);
    }
    result
}

/// Atomically replace a private local operator file with caller-supplied bytes.
///
/// This is a trusted in-process persistence seam. It grants no tool or wire
/// authority. Callers bound and validate their payload and hold any required
/// same-directory mutation lock. Reparse/symlink targets and foreign ownership
/// are rejected; publication errors must be reconciled by rereading the file.
#[cfg(windows)]
pub fn write_owner_only_atomic(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    crate::windows_private_fs::write_config(path, contents)
}

#[cfg(not(any(unix, windows)))]
pub fn write_owner_only_atomic(_path: &Path, _contents: &[u8]) -> Result<(), std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "private configuration storage is unsupported",
    ))
}

#[cfg(unix)]
fn set_owner_only_directory(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

#[cfg(windows)]
fn set_owner_only_directory(path: &Path) -> Result<(), std::io::Error> {
    crate::windows_private_fs::protect_path(path, true)
}

#[cfg(not(any(unix, windows)))]
fn set_owner_only_directory(_path: &Path) -> Result<(), std::io::Error> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "private directory protection is unsupported",
    ))
}

/// Get the platform-appropriate config directory.
pub fn config_dir() -> PathBuf {
    renamed_app_dir(dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")))
}

/// Directory name used under the platform config/data roots.
const APP_DIR_NAME: &str = "starlings";
/// Directory name used by releases up to v0.3.0 (published as AI Agent OS).
const LEGACY_APP_DIR_NAME: &str = "ai-agent-os";

/// Resolve the application directory under `base`. An installation that
/// already has only the pre-rename directory keeps using it, so existing
/// configuration and data are found without a migration step.
fn renamed_app_dir(base: PathBuf) -> PathBuf {
    let current = base.join(APP_DIR_NAME);
    let legacy = base.join(LEGACY_APP_DIR_NAME);
    if !current.exists() && legacy.is_dir() {
        legacy
    } else {
        current
    }
}

/// Environment variable naming the configuration file to use instead of
/// `config.toml` in [`config_dir`]. Only an absolute path is honoured; see
/// [`explicit_config_path`].
pub const CONFIG_PATH_ENV: &str = "STARLINGS_CONFIG";

/// The configuration file named by [`CONFIG_PATH_ENV`], if it is set.
///
/// `Some(Err(path))` means the variable holds a relative path, which entry
/// points must refuse: what it names would depend on the working directory.
pub fn explicit_config_path() -> Option<Result<PathBuf, PathBuf>> {
    let path = PathBuf::from(std::env::var_os(CONFIG_PATH_ENV).filter(|v| !v.is_empty())?);
    Some(if path.is_absolute() {
        Ok(path)
    } else {
        Err(path)
    })
}

/// Get the config file path: an absolute [`CONFIG_PATH_ENV`] when set,
/// otherwise `config.toml` in [`config_dir`].
pub fn config_file_path() -> PathBuf {
    match explicit_config_path() {
        Some(Ok(path)) => path,
        _ => config_dir().join("config.toml"),
    }
}

/// Stable owner identity for trusted local operator persistence.
///
/// This identifies the OS operator, not a tenant or remote API principal.
pub fn local_operator_identity() -> std::io::Result<String> {
    #[cfg(windows)]
    {
        crate::windows_private_fs::operator_identity()
    }
    #[cfg(unix)]
    {
        Ok(format!("unix-user:{}", unsafe { libc::geteuid() }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "local operator identity is unsupported",
        ))
    }
}

/// Get the default data directory.
fn default_data_dir() -> PathBuf {
    renamed_app_dir(dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renamed_app_dir_prefers_new_and_falls_back_to_legacy_only() {
        let base = std::env::temp_dir().join(format!("starlings-app-dir-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        // Fresh install: the new name.
        assert_eq!(renamed_app_dir(base.clone()), base.join(APP_DIR_NAME));
        // Pre-rename install: keep using the directory that holds the data.
        std::fs::create_dir(base.join(LEGACY_APP_DIR_NAME)).unwrap();
        assert_eq!(
            renamed_app_dir(base.clone()),
            base.join(LEGACY_APP_DIR_NAME)
        );
        // Both present: the new name wins.
        std::fs::create_dir(base.join(APP_DIR_NAME)).unwrap();
        assert_eq!(renamed_app_dir(base.clone()), base.join(APP_DIR_NAME));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn operator_byte_writer_replaces_privately_rejects_links_and_cleans_staging() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("rules.json");
        let first = br#"{"rules":["first"]}"#;
        let second = br#"{"rules":["second"]}"#;
        write_owner_only_atomic(&path, first).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        crate::windows_private_fs::grant_world_read_for_test(&path, false);
        write_owner_only_atomic(&path, second).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), second);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        #[cfg(windows)]
        crate::windows_private_fs::verify_path(&path, false).unwrap();
        let linked = root.path().join("linked-rules.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&path, &linked).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&path, &linked).unwrap();
        assert!(write_owner_only_atomic(&linked, first).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), second);
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
        assert_eq!(
            local_operator_identity().unwrap(),
            local_operator_identity().unwrap()
        );
    }

    #[test]
    fn default_config() {
        let cfg = Config::default();
        assert_eq!(cfg.llm_provider, "azure-openai");
        assert!(!cfg.setup_complete);
        assert!(cfg.api_keys.is_empty());
        assert!(!cfg.cluster_raft.enabled);
        assert!(!cfg.cluster_raft.bootstrap);
    }

    fn valid_cluster_raft_config() -> ClusterRaftConfig {
        let root =
            std::env::temp_dir().join(format!("starlings-raft-config-{}", uuid::Uuid::new_v4()));
        ClusterRaftConfig {
            enabled: true,
            bootstrap: true,
            node_id: 1,
            authority_cluster_id: "00000000-0000-0000-0000-000000000100".into(),
            members: vec![ClusterRaftMemberConfig {
                node_id: 1,
                application_node_id: "00000000-0000-0000-0000-000000000001".into(),
                application_endpoint: "127.0.0.1:7777".into(),
                application_tls_server_certificate_sha256: None,
                endpoint: "127.0.0.1:8788".into(),
                server_name: "node-1.starlings.test".into(),
                tls_certificate_sha256: "a".repeat(64),
                tls_certificate_sha256_overlap: Vec::new(),
                tls_client_certificate_sha256: "b".repeat(64),
                tls_client_certificate_sha256_overlap: Vec::new(),
                identity_public_key: "c".repeat(64),
            }],
            server_certificate_path: Some(root.join("server.pem")),
            server_private_key_path: Some(root.join("server-key.pem")),
            client_certificate_path: Some(root.join("client.pem")),
            client_private_key_path: Some(root.join("client-key.pem")),
            peer_ca_path: Some(root.join("ca.pem")),
            ..Default::default()
        }
    }

    #[test]
    fn cluster_raft_defaults_off_and_enabled_configuration_is_strict() {
        let legacy =
            "llm_provider = \"local\"\ndefault_model = \"m\"\ndata_dir = \"/tmp/x\"\n[api_keys]\n";
        let config = Config::from_toml(legacy).unwrap();
        assert!(!config.cluster_raft.enabled);

        let configured = valid_cluster_raft_config();
        configured.validate().expect("valid cluster config");
        let config = Config {
            cluster_raft: configured.clone(),
            ..Default::default()
        };
        let serialized = toml::to_string_pretty(&config).expect("serialize config");
        let parsed = Config::from_toml(&serialized).expect("parse config");
        assert_eq!(parsed.cluster_raft, configured);

        let unknown = serialized.replace(
            "[cluster_raft]",
            "[cluster_raft]\nunknown_cluster_option = true",
        );
        assert!(matches!(
            Config::from_toml(&unknown),
            Err(ConfigLoadError::Parse { .. })
        ));
    }

    #[test]
    fn cluster_raft_configuration_rejects_partial_and_ambiguous_identity() {
        let mut config = valid_cluster_raft_config();
        config.enabled = false;
        assert!(config.validate().unwrap_err().contains("bootstrap"));

        let mut config = valid_cluster_raft_config();
        config.server_private_key_path = Some(PathBuf::from("relative-key.pem"));
        assert!(config.validate().unwrap_err().contains("absolute"));

        let mut config = valid_cluster_raft_config();
        config.members[0].tls_certificate_sha256 = "uppercase".into();
        assert!(config
            .validate()
            .unwrap_err()
            .contains("lowercase hexadecimal"));

        let mut config = valid_cluster_raft_config();
        config.members[0].application_tls_server_certificate_sha256 =
            Some("application-cert".into());
        assert!(config
            .validate()
            .unwrap_err()
            .contains("application_tls_server_certificate_sha256"));

        let mut config = valid_cluster_raft_config();
        let mut second = config.members[0].clone();
        second.node_id = 2;
        second.application_node_id = "00000000-0000-0000-0000-000000000002".into();
        second.application_endpoint = "127.0.0.1:7778".into();
        second.endpoint = "127.0.0.1:8789".into();
        second.tls_client_certificate_sha256 = "c".repeat(64);
        second.identity_public_key = "d".repeat(64);
        config.members.push(second);
        assert!(config
            .validate()
            .unwrap_err()
            .contains("duplicate server certificate"));
    }

    #[test]
    fn cluster_raft_voter_subset_is_bounded_by_the_trusted_catalog() {
        let mut config = valid_cluster_raft_config();
        let mut second = config.members[0].clone();
        second.node_id = 2;
        second.application_node_id = "00000000-0000-0000-0000-000000000002".into();
        second.application_endpoint = "127.0.0.1:7778".into();
        second.endpoint = "127.0.0.1:8789".into();
        second.server_name = "node-2.starlings.test".into();
        second.tls_certificate_sha256 = "d".repeat(64);
        second.tls_client_certificate_sha256 = "e".repeat(64);
        second.identity_public_key = "f".repeat(64);
        config.members.push(second);

        assert_eq!(config.desired_voter_ids(), BTreeSet::from([1, 2]));
        config.voter_ids = vec![2];
        config.voter_set_generation = 1;
        config
            .validate()
            .expect("one trusted voter is a valid desired subset");
        assert_eq!(config.desired_voter_ids(), BTreeSet::from([2]));

        config.voter_ids = vec![2, 2];
        assert!(config.validate().unwrap_err().contains("duplicate"));
        config.voter_ids = vec![3];
        assert!(config.validate().unwrap_err().contains("absent"));
        config.voter_ids = vec![0];
        assert!(config.validate().unwrap_err().contains("reserved"));
    }

    #[test]
    fn cluster_raft_transport_overlap_is_versioned_bounded_and_expiring() {
        let mut config = valid_cluster_raft_config();
        config.members[0].tls_certificate_sha256_overlap = vec!["d".repeat(64)];
        assert!(config.validate().unwrap_err().contains("generation-zero"));

        config.transport_trust_generation = 1;
        assert!(config
            .validate()
            .unwrap_err()
            .contains("requires transport_trust_overlap_not_after"));

        config.transport_trust_overlap_not_after =
            Some(chrono::Utc::now() + chrono::Duration::hours(1));
        config.validate().expect("bounded next-generation overlap");
        let encoded = toml::to_string(&config).expect("serialize overlap configuration");
        let decoded: ClusterRaftConfig =
            toml::from_str(&encoded).expect("deserialize overlap configuration");
        assert_eq!(decoded, config);

        config.transport_trust_overlap_not_after =
            Some(chrono::Utc::now() + chrono::Duration::days(31));
        assert!(config.validate().unwrap_err().contains("30 days"));

        config.transport_trust_overlap_not_after =
            Some(chrono::Utc::now() - chrono::Duration::seconds(1));
        assert!(config.validate().unwrap_err().contains("future"));

        config.transport_trust_overlap_not_after =
            Some(chrono::Utc::now() + chrono::Duration::hours(1));
        config.members[0]
            .tls_certificate_sha256_overlap
            .push("d".repeat(64));
        assert!(config.validate().unwrap_err().contains("duplicate"));
    }

    #[test]
    fn cluster_raft_separates_immutable_complete_and_transport_authority_catalogs() {
        let mut config = valid_cluster_raft_config();
        let seed = ClusterAuthorityGenesisMemberConfig {
            application_node_id: config.members[0].application_node_id.clone(),
            application_endpoint: config.members[0].application_endpoint.clone(),
            application_tls_server_certificate_sha256: config.members[0]
                .application_tls_server_certificate_sha256
                .clone(),
            identity_public_key: config.members[0].identity_public_key.clone(),
        };
        config.authority_genesis_members = vec![seed.clone()];
        config.authority_members = vec![seed.clone()];
        config
            .validate()
            .expect("explicit bootstrap catalogs match transport exactly");
        let encoded = toml::to_string(&config).expect("serialize authority catalogs");
        let decoded: ClusterRaftConfig =
            toml::from_str(&encoded).expect("deserialize authority catalogs");
        assert_eq!(decoded, config);

        let mut second = config.members[0].clone();
        second.node_id = 2;
        second.application_node_id = "00000000-0000-0000-0000-000000000002".into();
        second.application_endpoint = "127.0.0.1:7778".into();
        second.endpoint = "127.0.0.1:8789".into();
        second.server_name = "node-2.starlings.test".into();
        second.tls_certificate_sha256 = "d".repeat(64);
        second.tls_client_certificate_sha256 = "e".repeat(64);
        second.identity_public_key = "f".repeat(64);
        let second_authority = ClusterAuthorityGenesisMemberConfig {
            application_node_id: second.application_node_id.clone(),
            application_endpoint: second.application_endpoint.clone(),
            application_tls_server_certificate_sha256: second
                .application_tls_server_certificate_sha256
                .clone(),
            identity_public_key: second.identity_public_key.clone(),
        };
        config.bootstrap = false;
        config.transport_trust_generation = 1;
        config.voter_ids = vec![1];
        config.members.push(second);
        config.authority_members.push(second_authority);
        config
            .validate()
            .expect("challenged application member may join transport after genesis");

        config.members.pop();
        config.transport_trust_generation = 2;
        config
            .validate()
            .expect("complete authority retains an identity removed from transport");

        let mut missing_current = config.clone();
        missing_current.authority_members.clear();
        missing_current.authority_genesis_members.clear();
        missing_current
            .authority_members
            .push(ClusterAuthorityGenesisMemberConfig {
                application_node_id: "00000000-0000-0000-0000-000000000002".into(),
                application_endpoint: "127.0.0.1:7778".into(),
                application_tls_server_certificate_sha256: None,
                identity_public_key: "f".repeat(64),
            });
        assert!(missing_current
            .validate()
            .unwrap_err()
            .contains("transport member is absent"));

        let mut forged_genesis = config;
        forged_genesis.authority_genesis_members[0].identity_public_key = "0".repeat(64);
        assert!(forged_genesis
            .validate()
            .unwrap_err()
            .contains("genesis identity"));
    }

    #[test]
    fn config_load_error_stays_compact_and_preserves_parse_details() {
        assert!(
            std::mem::size_of::<ConfigLoadError>() <= 64,
            "configuration errors must stay cheap to return on every supported platform"
        );

        let error = Config::from_toml("this is = not valid toml ][").unwrap_err();
        match error {
            ConfigLoadError::Parse { path, source } => {
                assert_eq!(path, Path::new("<inline>"));
                assert!(!source.to_string().is_empty());
            }
            other => panic!("expected a parse error, got {other}"),
        }
    }

    #[test]
    fn save_and_load_config() {
        let dir = std::env::temp_dir().join(format!("cfg_test_{}", uuid::Uuid::new_v4()));
        let path = dir.join("config.toml");

        let mut cfg = Config::default();
        cfg.set_api_key("openai", "sk-test-123".to_string());
        cfg.setup_complete = true;
        cfg.save_to(&path).unwrap();

        let loaded = Config::load_from(&path);
        assert_eq!(loaded.get_api_key("openai"), Some("sk-test-123"));
        assert!(loaded.setup_complete);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The saved configuration holds cleartext provider API keys, so it must
    /// never be readable by other local users. A pre-existing file left at the
    /// default umask by an older build is repaired rather than preserved.
    #[cfg(unix)]
    #[test]
    fn saved_config_is_owner_only_and_repairs_permissive_existing_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("cfg_perm_{}", uuid::Uuid::new_v4()));
        let path = dir.join("config.toml");

        let mut cfg = Config::default();
        cfg.set_api_key("openai", "sk-secret".to_string());
        cfg.save_to(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "new config must be owner-only, got {mode:o}");
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "config directory must be owner-only, got {dir_mode:o}"
        );

        // A world-readable file from an earlier release is tightened on save.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        cfg.save_to(&path).unwrap();
        let repaired = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            repaired, 0o600,
            "existing permissive config must be repaired, got {repaired:o}"
        );
        assert_eq!(
            Config::load_from(&path).get_api_key("openai"),
            Some("sk-secret"),
            "tightening permissions must not corrupt the contents"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(windows)]
    #[test]
    fn saved_config_is_owner_only_and_repairs_permissive_existing_files() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config/config.toml");
        let mut config = Config::default();
        config.set_api_key("private-fixture", "fixture-value-no-live-provider".into());
        config.save_to(&path).unwrap();
        crate::windows_private_fs::verify_path(&path, false).unwrap();
        crate::windows_private_fs::verify_path(path.parent().unwrap(), true).unwrap();
        crate::windows_private_fs::grant_world_read_for_test(&path, false);
        config.save_to(&path).unwrap();
        crate::windows_private_fs::verify_path(&path, false).unwrap();
        assert_eq!(
            Config::load_from(&path).get_api_key("private-fixture"),
            Some("fixture-value-no-live-provider")
        );
        let linked = path.parent().unwrap().join("linked-config.toml");
        std::os::windows::fs::symlink_file(&path, &linked).unwrap();
        assert!(Config::try_load_from(&linked).is_err());
    }

    #[test]
    fn load_missing_file_returns_default() {
        let cfg = Config::load_from(Path::new("/nonexistent/path/config.toml"));
        assert_eq!(cfg.llm_provider, "azure-openai");
    }

    #[test]
    fn compatibility_loader_fails_closed_on_malformed_file() {
        let dir = std::env::temp_dir().join(format!("cfg_bad_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "this is = not valid toml ][").unwrap();

        let result = std::panic::catch_unwind(|| Config::load_from(&path));
        std::fs::remove_dir_all(&dir).ok();
        let panic = result.expect_err("compatibility loader must fail closed");
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(message.contains("configuration must be valid"), "{message}");
    }

    #[test]
    fn config_roundtrip_toml() {
        let mut cfg = Config::default();
        cfg.set_api_key("anthropic", "sk-ant-xxx".to_string());
        cfg.default_model = "claude-3".to_string();

        let toml_str = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.default_model, "claude-3");
        assert_eq!(parsed.get_api_key("anthropic"), Some("sk-ant-xxx"));
    }

    #[test]
    fn the_default_agent_budget_admits_the_largest_default_request() {
        let budgets = Config::from_toml(
            "llm_provider = \"local\"\ndefault_model = \"m\"\ndata_dir = \"/tmp/x\"\n[api_keys]\n",
        )
        .unwrap()
        .budgets;
        let largest = budgets.max_context_tokens + u64::from(budgets.max_output_tokens_per_request);
        assert!(budgets.agent_tokens_per_min >= 2 * largest, "{budgets:?}");
        assert!(budgets.tpm >= budgets.agent_tokens_per_min, "{budgets:?}");
    }

    #[test]
    fn budgets_default_when_absent_and_roundtrip() {
        // A config file with no [budgets] section still loads (serde default).
        let toml =
            "llm_provider = \"local\"\ndefault_model = \"m\"\ndata_dir = \"/tmp/x\"\n[api_keys]\n";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert_eq!(cfg.budgets.agent_tokens_per_min, 300_000);
        assert_eq!(cfg.budgets.tpm, 900_000);
        assert_eq!(cfg.budgets.tenant_tokens_per_min, 0);
        assert_eq!(cfg.budgets.rpm, 60);
        assert_eq!(cfg.budgets.max_tool_calls, 0);
        assert_eq!(cfg.budgets.max_concurrent_tool_calls, 0);
        assert_eq!(cfg.budgets.max_output_tokens_per_request, 4_096);

        // And an explicit budget round-trips through TOML.
        let mut cfg = Config::default();
        cfg.budgets.agent_tokens_per_min = 12_345;
        cfg.budgets.tenant_tokens_per_min = 54_321;
        cfg.budgets.max_tool_calls = 7;
        cfg.budgets.max_concurrent_tool_calls = 2;
        cfg.budgets.max_output_tokens_per_request = 2_048;
        let s = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&s).unwrap();
        assert_eq!(parsed.budgets.agent_tokens_per_min, 12_345);
        assert_eq!(parsed.budgets.tenant_tokens_per_min, 54_321);
        assert_eq!(parsed.budgets.max_output_tokens_per_request, 2_048);
        assert_eq!(parsed.budgets.max_tool_calls, 7);
        assert_eq!(parsed.budgets.max_concurrent_tool_calls, 2);
    }

    #[test]
    fn scheduled_backups_default_off_and_validate_production_policy() {
        let legacy =
            "llm_provider = \"local\"\ndefault_model = \"m\"\ndata_dir = \"/tmp/x\"\n[api_keys]\n";
        let config = Config::from_toml(legacy).unwrap();
        assert!(!config.backup.enabled);
        assert!(config.backup.root.is_none());

        let root = std::env::temp_dir().join(format!("starlings-backups-{}", uuid::Uuid::new_v4()));
        // Let the TOML serializer escape platform-specific separators (notably
        // Windows backslashes) instead of interpolating a raw path into a
        // basic TOML string.
        let root_toml = toml::Value::String(root.to_string_lossy().into_owned()).to_string();
        let configured = format!(
            r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[backup]
enabled = true
root = {}
interval_seconds = 60
run_on_start = false
keep_latest = 3
max_age_seconds = 3600
"#,
            root_toml
        );
        let config = Config::from_toml(&configured).unwrap();
        assert!(config.backup.enabled);
        assert_eq!(config.backup.root.as_deref(), Some(root.as_path()));
        assert_eq!(config.backup.keep_latest, 3);
        assert!(!config.backup.run_on_start);
    }

    #[test]
    fn scheduled_backup_config_fails_closed_when_unsafe_or_incomplete() {
        let mut config = Config::default();
        config.backup.signing_key_path =
            Some(std::env::temp_dir().join("starlings-backup-signing.pk8"));
        assert!(config
            .backup
            .validate()
            .unwrap_err()
            .contains("configured together"));

        config.backup.signing_key_id = Some("release\ninjection".into());
        assert!(config
            .backup
            .validate()
            .unwrap_err()
            .contains("ASCII letters"));

        config.backup.signing_key_id = Some("release-2026.1".into());
        config.backup.signing_key_path = Some(PathBuf::from("relative/backup.pk8"));
        assert!(config.backup.validate().unwrap_err().contains("absolute"));

        config.backup.signing_key_path = None;
        config.backup.signing_key_id = None;
        config.backup.enabled = true;
        assert!(config.backup.validate().unwrap_err().contains("root"));

        config.backup.root = Some(PathBuf::from("relative/backups"));
        assert!(config.backup.validate().unwrap_err().contains("absolute"));

        config.backup.root = Some(std::env::temp_dir().join("starlings-backups"));
        config.backup.interval_seconds = 0;
        assert!(config
            .backup
            .validate()
            .unwrap_err()
            .contains("interval_seconds"));

        config.backup.interval_seconds = 60;
        config.backup.keep_latest = 0;
        assert!(config
            .backup
            .validate()
            .unwrap_err()
            .contains("keep_latest"));

        config.backup.keep_latest = 1;
        config.backup.max_age_seconds = 30;
        assert!(config
            .backup
            .validate()
            .unwrap_err()
            .contains("at least backup.interval_seconds"));
    }

    #[test]
    fn storage_encryption_defaults_off_and_required_policy_fails_closed() {
        let legacy =
            "llm_provider = \"local\"\ndefault_model = \"m\"\ndata_dir = \"/tmp/x\"\n[api_keys]\n";
        let config = Config::from_toml(legacy).unwrap();
        assert!(!config.storage_encryption.required);
        assert!(!config.storage_encryption.enabled());

        let required_without_key = r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[storage_encryption]
required = true
"#;
        let error = Config::from_toml(required_without_key)
            .unwrap_err()
            .to_string();
        assert!(error.contains("key_path is required"), "{error}");

        let relative_key = r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[storage_encryption]
required = true
key_path = "keys/storage.json"
"#;
        let error = Config::from_toml(relative_key).unwrap_err().to_string();
        assert!(error.contains("absolute path"), "{error}");

        let configured = Config {
            storage_encryption: StorageEncryptionConfig {
                required: true,
                key_path: Some(std::env::temp_dir().join("starlings-storage-key.json")),
                retired_key_paths: vec![
                    std::env::temp_dir().join("starlings-storage-key-retired.json")
                ],
            },
            ..Config::default()
        };
        let encoded = toml::to_string_pretty(&configured).unwrap();
        let parsed = Config::from_toml(&encoded).unwrap();
        assert!(parsed.storage_encryption.required);
        assert!(parsed.storage_encryption.enabled());
        assert_eq!(
            parsed.storage_encryption.key_path,
            configured.storage_encryption.key_path
        );
        assert_eq!(
            parsed.storage_encryption.retired_key_paths,
            configured.storage_encryption.retired_key_paths
        );

        let mut invalid = configured.clone();
        invalid.storage_encryption.retired_key_paths = vec![PathBuf::from("relative/retired.json")];
        assert!(invalid
            .storage_encryption
            .validate()
            .unwrap_err()
            .contains("must be absolute"));
        invalid.storage_encryption.retired_key_paths =
            vec![invalid.storage_encryption.key_path.clone().unwrap()];
        assert!(invalid
            .storage_encryption
            .validate()
            .unwrap_err()
            .contains("more than once"));
        invalid.storage_encryption.key_path = None;
        invalid.storage_encryption.required = false;
        assert!(invalid
            .storage_encryption
            .validate()
            .unwrap_err()
            .contains("require a current"));
    }

    #[test]
    fn backup_signing_identity_roundtrips_without_becoming_enabled_by_default() {
        let mut config = Config::default();
        let signing_key_path = std::env::temp_dir().join("starlings-backup-signing.pk8");
        config.backup.signing_key_path = Some(signing_key_path.clone());
        config.backup.signing_key_id = Some("release-2026.1".into());

        let encoded = toml::to_string_pretty(&config).unwrap();
        let parsed = Config::from_toml(&encoded).unwrap();
        assert!(!parsed.backup.enabled);
        assert_eq!(
            parsed.backup.signing_key_path.as_deref(),
            Some(signing_key_path.as_path())
        );
        assert_eq!(
            parsed.backup.signing_key_id.as_deref(),
            Some("release-2026.1")
        );
    }

    #[test]
    fn detailed_token_pricing_roundtrips_and_legacy_toml_stays_compatible() {
        let mut cfg = Config::default();
        cfg.budgets.default_token_pricing = Some(TokenPricing {
            input_usd_per_1k_tokens: 1.0,
            cached_input_usd_per_1k_tokens: 0.1,
            output_usd_per_1k_tokens: 2.0,
        });
        cfg.budgets.provider_token_pricing.insert(
            "openai".into(),
            TokenPricing {
                input_usd_per_1k_tokens: 3.0,
                cached_input_usd_per_1k_tokens: 0.3,
                output_usd_per_1k_tokens: 6.0,
            },
        );
        cfg.budgets
            .provider_model_token_pricing
            .entry("openai".into())
            .or_default()
            .insert(
                "gpt-4o".into(),
                TokenPricing {
                    input_usd_per_1k_tokens: 4.0,
                    cached_input_usd_per_1k_tokens: 0.4,
                    output_usd_per_1k_tokens: 8.0,
                },
            );

        let encoded = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&encoded).unwrap();
        assert_eq!(
            parsed.budgets.default_token_pricing,
            cfg.budgets.default_token_pricing
        );
        assert_eq!(
            parsed.budgets.provider_token_pricing,
            cfg.budgets.provider_token_pricing
        );
        assert_eq!(
            parsed.budgets.provider_model_token_pricing,
            cfg.budgets.provider_model_token_pricing
        );

        let legacy = r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[budgets]
usd_per_1k_tokens = 2.5
[budgets.provider_pricing]
openai = 3.5
"#;
        let parsed: Config = toml::from_str(legacy).unwrap();
        assert_eq!(parsed.budgets.usd_per_1k_tokens, 2.5);
        assert_eq!(parsed.budgets.provider_pricing["openai"], 3.5);
        assert!(parsed.budgets.default_token_pricing.is_none());
        assert!(parsed.budgets.provider_token_pricing.is_empty());
        assert!(parsed.budgets.provider_model_token_pricing.is_empty());
    }

    #[test]
    fn detailed_token_pricing_rejects_invalid_values_and_empty_keys() {
        let missing_output_bound = BudgetConfig {
            max_output_tokens_per_request: 0,
            ..BudgetConfig::default()
        };
        assert!(missing_output_bound
            .validate()
            .unwrap_err()
            .contains("max_output_tokens_per_request"));

        let mut budgets = BudgetConfig {
            default_token_pricing: Some(TokenPricing {
                input_usd_per_1k_tokens: f64::NAN,
                cached_input_usd_per_1k_tokens: 0.0,
                output_usd_per_1k_tokens: 0.0,
            }),
            ..BudgetConfig::default()
        };
        assert!(budgets.validate().unwrap_err().contains("finite"));

        budgets.default_token_pricing = Some(TokenPricing {
            input_usd_per_1k_tokens: 0.0,
            cached_input_usd_per_1k_tokens: -0.01,
            output_usd_per_1k_tokens: 0.0,
        });
        assert!(budgets.validate().unwrap_err().contains("non-negative"));

        budgets.default_token_pricing = None;
        budgets.provider_token_pricing.insert(
            " ".into(),
            TokenPricing {
                input_usd_per_1k_tokens: 0.0,
                cached_input_usd_per_1k_tokens: 0.0,
                output_usd_per_1k_tokens: 0.0,
            },
        );
        assert!(budgets.validate().unwrap_err().contains("empty provider"));

        let mut budgets = BudgetConfig {
            max_usd: f64::INFINITY,
            ..BudgetConfig::default()
        };
        assert!(budgets.validate().unwrap_err().contains("max_usd"));
        budgets.max_usd = 0.0;
        budgets.provider_pricing.insert("legacy".into(), -1.0);
        assert!(budgets
            .validate()
            .unwrap_err()
            .contains("provider_pricing.legacy"));
        budgets.provider_pricing.clear();
        budgets.provider_model_token_pricing.insert(
            "provider".into(),
            HashMap::from([(
                " ".into(),
                TokenPricing {
                    input_usd_per_1k_tokens: 0.0,
                    cached_input_usd_per_1k_tokens: 0.0,
                    output_usd_per_1k_tokens: 0.0,
                },
            )]),
        );
        assert!(budgets.validate().unwrap_err().contains("empty model"));
    }

    #[test]
    fn strict_loader_rejects_malformed_or_invalid_detailed_pricing() {
        let dir = std::env::temp_dir().join(format!("cfg_pricing_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(
            &path,
            r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[budgets.default_token_pricing]
input_usd_per_1k_tokens = -1.0
cached_input_usd_per_1k_tokens = 0.1
output_usd_per_1k_tokens = 2.0
"#,
        )
        .unwrap();
        let error = Config::try_load_from(&path).unwrap_err().to_string();
        assert!(error.contains("invalid budget configuration"), "{error}");

        std::fs::write(
            &path,
            r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[budgets.default_token_pricing]
input_usd_per_1k_tokens = 1.0
"#,
        )
        .unwrap();
        let error = Config::try_load_from(&path).unwrap_err().to_string();
        assert!(error.contains("invalid config file"), "{error}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn strict_loader_defaults_only_for_missing_file_and_rejects_unknown_or_infinite_prices() {
        let missing =
            std::env::temp_dir().join(format!("cfg_missing_{}/config.toml", uuid::Uuid::new_v4()));
        let cfg = Config::try_load_from(&missing).unwrap();
        assert_eq!(cfg.llm_provider, Config::default().llm_provider);

        let unknown = r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[budgets]
usd_per_1k_toknes = 1.0
"#;
        let error = Config::from_toml(unknown).unwrap_err().to_string();
        assert!(error.contains("unknown field"), "{error}");

        let unknown_detailed = r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[budgets.default_token_pricing]
input_usd_per_1k_tokens = 1.0
cached_input_usd_per_1k_tokens = 0.1
output_usd_per_1k_tokens = 2.0
output_usd_per_million_tokens = 2000.0
"#;
        let error = Config::from_toml(unknown_detailed).unwrap_err().to_string();
        assert!(error.contains("unknown field"), "{error}");

        let infinite = r#"
llm_provider = "local"
default_model = "m"
data_dir = "/tmp/x"
[api_keys]
[budgets]
usd_per_1k_tokens = inf
"#;
        let error = Config::from_toml(infinite).unwrap_err().to_string();
        assert!(error.contains("finite"), "{error}");
    }

    #[test]
    fn invalid_budget_config_cannot_overwrite_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("cfg_save_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "keep me").unwrap();
        let mut cfg = Config::default();
        cfg.budgets.max_usd = f64::NAN;

        let error = cfg.save_to(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep me");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn mac_fields_default_and_roundtrip() {
        // A config without MAC fields loads the enforcing, default-deny
        // baseline policy rather than silently becoming permissive.
        let toml =
            "llm_provider = \"local\"\ndefault_model = \"m\"\ndata_dir = \"/tmp/x\"\n[api_keys]\n";
        let cfg: Config = toml::from_str(toml).unwrap();
        assert!(cfg.mac_enforcing);
        assert!(!cfg.mac_rules.is_empty());

        // Enforcing + a rule round-trips through TOML.
        let cfg = Config {
            mac_enforcing: true,
            mac_rules: vec![crate::mac::PolicyRule {
                subject: "profile:standard".into(),
                action: "write".into(),
                object: "*".into(),
                decision: "deny".into(),
            }],
            ..Config::default()
        };
        let s = toml::to_string_pretty(&cfg).unwrap();
        let parsed: Config = toml::from_str(&s).unwrap();
        assert!(parsed.mac_enforcing);
        assert_eq!(parsed.mac_rules.len(), 1);
        assert_eq!(parsed.mac_rules[0].decision, "deny");
    }

    #[test]
    fn resolve_mac_uses_inline_when_no_policy_file() {
        let cfg = Config {
            mac_enforcing: true,
            mac_rules: vec![crate::mac::PolicyRule {
                subject: "*".into(),
                action: "read".into(),
                object: "*".into(),
                decision: "allow".into(),
            }],
            ..Config::default()
        };
        let (enforcing, rules) = cfg.resolve_mac().unwrap();
        assert!(enforcing);
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn resolve_mac_rejects_noncanonical_inline_action_and_decision_labels() {
        let mut cfg = Config {
            mac_rules: vec![crate::mac::PolicyRule {
                subject: "*".into(),
                action: "execute".into(),
                object: "*".into(),
                decision: "allow".into(),
            }],
            ..Config::default()
        };
        let action_error = cfg.resolve_mac().unwrap_err();
        assert!(
            action_error.contains("unknown action label 'execute'"),
            "{action_error}"
        );
        assert!(
            action_error.contains("`exec`, not `execute`"),
            "{action_error}"
        );

        cfg.mac_rules[0].action = "exec".into();
        cfg.mac_rules[0].decision = "alow".into();
        let decision_error = cfg.resolve_mac().unwrap_err();
        assert!(
            decision_error.contains("unknown decision 'alow'"),
            "{decision_error}"
        );
    }

    #[test]
    fn resolve_mac_policy_file_supersedes_inline() {
        let dir = std::env::temp_dir();
        let path = dir.join("starlings-test-policy-supersede.toml");
        std::fs::write(
            &path,
            r#"
enforcing = true
default = "deny"

[[rule]]
subject = "*"
action = "write"
object = "/etc/**"
decision = "deny"
"#,
        )
        .unwrap();

        // Inline says enforcing=false with no rules; the file must win.
        let cfg = Config {
            mac_enforcing: false,
            mac_rules: Vec::new(),
            policy_file: Some(path.clone()),
            ..Config::default()
        };

        let (enforcing, rules) = cfg.resolve_mac().unwrap();
        assert!(
            enforcing,
            "policy file's enforcing flag should supersede inline"
        );
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].object, "/etc/**");

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn resolve_mac_malformed_policy_file_is_an_error() {
        let dir = std::env::temp_dir();
        let path = dir.join("starlings-test-policy-bad.toml");
        // Unknown decision value — typed parse rejects it.
        std::fs::write(
            &path,
            "[[rule]]\nsubject = \"*\"\naction = \"read\"\nobject = \"*\"\ndecision = \"alow\"\n",
        )
        .unwrap();

        let cfg = Config {
            policy_file: Some(path.clone()),
            ..Config::default()
        };
        let err = cfg.resolve_mac().unwrap_err();
        assert!(err.contains("invalid policy file"), "got: {err}");

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn resolve_mac_missing_policy_file_is_an_error() {
        let cfg = Config {
            policy_file: Some(std::path::PathBuf::from(
                "/nonexistent/starlings/policy/does-not-exist.toml",
            )),
            ..Config::default()
        };
        let err = cfg.resolve_mac().unwrap_err();
        assert!(err.contains("cannot read policy file"), "got: {err}");
    }
}
